import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import javax.lang.model.element.*;
import javax.lang.model.util.Types;
import javax.tools.*;

/** Attributes saved Java source to locate process APIs. It never runs the source. */
public class CommandEvidenceProbe {
    private static final Set<String> REQUEST_TYPES = Set.of(
        "javax.servlet.ServletRequest", "javax.servlet.http.HttpServletRequest",
        "jakarta.servlet.ServletRequest", "jakarta.servlet.http.HttpServletRequest");
    private static final Set<String> REQUEST_READS = Set.of(
        "getParameter", "getParameterValues", "getParameterMap", "getParameterNames", "getHeader", "getHeaders", "getCookies",
        "getQueryString", "getRequestURI", "getPathInfo", "getReader", "getInputStream");

    static boolean isHttpRead(String owner, String method) {
        return REQUEST_TYPES.contains(owner) && REQUEST_READS.contains(method);
    }

    static boolean isCookie(String type) {
        return type.equals("javax.servlet.http.Cookie") || type.equals("jakarta.servlet.http.Cookie");
    }

    private static String role(String owner, String method, List<String> parameters) {
        if (owner.equals("java.lang.Runtime") && method.equals("exec") && !parameters.isEmpty()) {
            return parameters.get(0).equals("java.lang.String") ? "runtime_string_exec" : "runtime_vector_exec";
        }
        if (owner.equals("java.lang.ProcessBuilder")) {
            if (method.equals("start") && parameters.isEmpty()) return "builder_start";
            if ((method.equals("<init>") || method.equals("command")) && !parameters.isEmpty()) {
                return parameters.get(0).equals("java.util.List") ? "builder_list_config" : "builder_vector_config";
            }
        }
        return isHttpRead(owner, method) ? "http_input" : null;
    }

    private static class Sites extends TreePathScanner<Void, Void> {
        private static final int MAX_LAUNCH_STATEMENTS = 16;
        private final CompilationUnitTree unit;
        private final Trees trees;
        private final Types types;
        private final SourcePositions positions;
        private final Map<Object, Integer> bindings = new HashMap<>();
        private final Map<Tree, Integer> scopes = new IdentityHashMap<>();
        private final CommandValueEvidence values;

        Sites(CompilationUnitTree unit, Trees trees, Types types, Map<java.net.URI, String> sourceNames,
              PathFactoryDispatch factory, Set<String> pinnedResources, Set<String> stringResources,
              boolean directoryReadOnlyInSnapshot, List<TreePath> callerSites) {
            this.unit = unit;
            this.trees = trees;
            this.types = types;
            this.positions = trees.getSourcePositions();
            this.values = Boolean.getBoolean("command.valueEvidence")
                ? new CommandValueEvidence(trees, this::firstLine, sourceNames, factory, pinnedResources, stringResources,
                                           directoryReadOnlyInSnapshot, callerSites) : null;
        }

        private long line(long position) {
            return position < 0 ? -1 : unit.getLineMap().getLineNumber(position);
        }

        private long firstLine(Tree tree) { return line(positions.getStartPosition(unit, tree)); }

        private long lastLine(Tree tree) { return line(positions.getEndPosition(unit, tree) - 1); }

        private Object localBuilder(TreePath receiver) {
            while (receiver.getLeaf() instanceof ParenthesizedTree parens) {
                receiver = new TreePath(receiver, parens.getExpression());
            }
            if (receiver.getLeaf() instanceof NewClassTree) return receiver.getLeaf();
            if (receiver.getLeaf() instanceof IdentifierTree) {
                var symbol = trees.getElement(receiver);
                if (symbol != null && Set.of(ElementKind.LOCAL_VARIABLE, ElementKind.RESOURCE_VARIABLE)
                        .contains(symbol.getKind())) return symbol;
            }
            return null;
        }

        private Object builderBinding(TreePath path, Tree call) {
            if (call instanceof NewClassTree) {
                var parent = path.getParentPath();
                if (parent.getLeaf() instanceof VariableTree variable && variable.getInitializer() == call) {
                    var symbol = trees.getElement(parent);
                    if (symbol != null && Set.of(ElementKind.LOCAL_VARIABLE, ElementKind.RESOURCE_VARIABLE)
                            .contains(symbol.getKind())) return symbol;
                }
                return call;
            }
            if (call instanceof MethodInvocationTree invocation
                    && invocation.getMethodSelect() instanceof MemberSelectTree select) {
                return localBuilder(new TreePath(new TreePath(path, select), select.getExpression()));
            }
            return null;
        }

        private ExpressionTree directCall(StatementTree statement) {
            if (statement instanceof VariableTree variable) return variable.getInitializer();
            if (statement instanceof ExpressionStatementTree expression) return expression.getExpression();
            return null;
        }

        private boolean transparentStatement(TreePath path) {
            if (path.getLeaf() instanceof EmptyStatementTree) return true;
            if (path.getLeaf() instanceof VariableTree variable) {
                return variable.getInitializer() == null || variable.getInitializer() instanceof LiteralTree;
            }
            return false;
        }

        private void reportEffectiveStart(TreePath config, TreePath scope, Tree statement, Object binding,
                                          List<? extends ExpressionTree> arguments) {
            if (!(binding instanceof VariableElement) || !(statement instanceof StatementTree configured)
                    || directCall(configured) != config.getLeaf()) return;
            // A command call can evaluate arguments after capturing a receiver. Restrict this proof to simple reads.
            if (config.getLeaf() instanceof MethodInvocationTree
                    && arguments.stream().anyMatch(arg -> !(arg instanceof IdentifierTree || arg instanceof LiteralTree))) return;
            var statementPath = TreePath.getPath(scope, statement);
            var parent = statementPath.getParentPath();
            if (!(parent.getLeaf() instanceof BlockTree block)) return;
            var statements = block.getStatements();
            int first = statements.indexOf(statement) + 1;
            if (first < 1) return;
            for (int index = first; index < Math.min(statements.size(), first + MAX_LAUNCH_STATEMENTS); index++) {
                var successor = statements.get(index);
                var successorPath = new TreePath(parent, successor);
                if (transparentStatement(successorPath)) continue;
                if (successor instanceof TryTree attempt && attempt.getResources().isEmpty()
                        && !attempt.getBlock().getStatements().isEmpty()) {
                    successor = attempt.getBlock().getStatements().get(0);
                    successorPath = new TreePath(new TreePath(successorPath, attempt.getBlock()), successor);
                }
                if (directCall(successor) instanceof MethodInvocationTree invoked) {
                    var site = new TreePath(successorPath, invoked);
                    if (trees.getElement(site) instanceof ExecutableElement target
                            && target.getEnclosingElement().toString().equals("java.lang.ProcessBuilder")
                            && binding.equals(builderBinding(site, invoked))) {
                        if (target.getSimpleName().contentEquals("start") && invoked.getArguments().isEmpty()) {
                            System.out.printf("LAUNCH\t%d\t%s%n", firstLine(invoked),
                                              index == first ? "adjacent" : "unchanged");
                            return;
                        }
                        if (target.getSimpleName().contentEquals("command") && !invoked.getArguments().isEmpty()) {
                            System.out.printf("LAUNCH_GAP\t%d\tconfiguration_replaced%n", firstLine(invoked));
                            return;
                        }
                    }
                }
                System.out.printf("LAUNCH_GAP\t%d\tintervening_effect_unverified%n", firstLine(successor));
                return;
            }
        }

        private void report(Tree call, List<? extends ExpressionTree> arguments) {
            var path = getCurrentPath();
            if (!(trees.getElement(path) instanceof ExecutableElement api)
                    || !(api.getEnclosingElement() instanceof TypeElement declaring)) return;
            String owner = declaring.getQualifiedName().toString();
            String method = api.getSimpleName().toString();
            var parameters = api.getParameters().stream().map(p -> types.erasure(p.asType()).toString()).toList();
            String kind = role(owner, method, parameters);
            if (kind == null) return;
            Tree statement = call;
            TreePath scope = null;
            for (var parent = path.getParentPath(); parent != null; parent = parent.getParentPath()) {
                var tree = parent.getLeaf();
                if (statement == call && tree instanceof StatementTree) statement = tree;
                if (tree instanceof MethodTree || tree instanceof LambdaExpressionTree) {
                    scope = parent;
                    break;
                }
                if (tree instanceof ClassTree) return;
            }
            if (scope == null || firstLine(call) < 1 || lastLine(statement) < 1) return;
            Object binding = kind.startsWith("builder_") ? builderBinding(path, call) : null;
            int bindingId = binding == null ? 0 : bindings.computeIfAbsent(binding, ignored -> bindings.size() + 1);
            int scopeId = scopes.computeIfAbsent(scope.getLeaf(), ignored -> scopes.size() + 1);
            String argumentLines = arguments.stream().map(arg -> Long.toString(firstLine(arg)))
                .collect(Collectors.joining(","));
            System.out.printf("SITE\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s%n",
                kind, owner, method, String.join(",", parameters), firstLine(call), lastLine(call),
                firstLine(statement), lastLine(statement), firstLine(scope.getLeaf()), lastLine(scope.getLeaf()), scopeId, bindingId,
                argumentLines);
            if (kind.endsWith("_config")) reportEffectiveStart(path, scope, statement, binding, arguments);
            if (values != null) values.report(path, scope, kind, arguments);
        }

        @Override public Void visitNewClass(NewClassTree tree, Void unused) {
            report(tree, tree.getArguments());
            return super.visitNewClass(tree, unused);
        }

        @Override public Void visitMethodInvocation(MethodInvocationTree tree, Void unused) {
            report(tree, tree.getArguments());
            return super.visitMethodInvocation(tree, unused);
        }
    }

    private static boolean hasDirectoryWriter(Trees trees, Iterable<? extends CompilationUnitTree> units) {
        var scanner = new TreePathScanner<Boolean, Void>() {
            @Override public Boolean visitMethodInvocation(MethodInvocationTree call, Void unused) {
                if (trees.getElement(getCurrentPath()) instanceof ExecutableElement method
                        && method.getEnclosingElement().toString().equals("java.lang.System")) {
                    String name = method.getSimpleName().toString();
                    if (name.equals("setProperties") || name.equals("getProperties")) return true;
                    if (name.equals("setProperty") || name.equals("clearProperty")) {
                        if (call.getArguments().isEmpty() || !(call.getArguments().get(0) instanceof LiteralTree word)
                                || "user.dir".equals(word.getValue())) return true;
                    }
                }
                return super.visitMethodInvocation(call, unused);
            }

            @Override public Boolean reduce(Boolean first, Boolean second) {
                return Boolean.TRUE.equals(first) || Boolean.TRUE.equals(second);
            }
        };
        for (var unit : units) if (Boolean.TRUE.equals(scanner.scan(unit, null))) return true;
        return false;
    }

    public static void main(String[] args) throws Exception {
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        try (var files = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var primary = Path.of(args[0]);
            var support = Path.of(args[2]);
            var sources = new java.util.ArrayList<Path>();
            var sourceNames = new HashMap<java.net.URI, String>();
            sources.add(primary);
            sourceNames.put(primary.toUri(), "F0");
            for (int i = 5; i < args.length; i++) {
                var helper = support.resolve(args[i]);
                sources.add(helper);
                sourceNames.put(helper.toUri(), args[i]);
            }
            var input = files.getJavaFileObjectsFromPaths(sources);
            var task = (JavacTask) compiler.getTask(null, files, diagnostics,
                List.of("-proc:none", "-classpath", args[1], "-sourcepath", args[2]), null, input);
            var units = task.parse();
            if (diagnostics.getDiagnostics().stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR)) {
                throw new IllegalArgumentException("Java syntax error in the saved source snapshot.");
            }
            task.analyze();
            long errors = diagnostics.getDiagnostics().stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR).count();
            System.out.printf("STATUS\t%d%n", errors);
            var filesByUnit = new IdentityHashMap<CompilationUnitTree, String>();
            for (var unit : units) filesByUnit.put(unit, sourceNames.get(unit.getSourceFile().toUri()));
            var properties = new HashMap<String, PathFactoryDispatch.Property>();
            for (var record : Files.readAllLines(Path.of(args[3]), StandardCharsets.UTF_8)) {
                var fields = record.split("\t", -1);
                properties.put(fields[0] + ":" + fields[1],
                               new PathFactoryDispatch.Property(fields[3], Long.parseLong(fields[4]), fields[2]));
            }
            var trees = Trees.instance(task);
            var types = task.getTypes();
            var factory = new PathFactoryDispatch(trees, types, task.getElements(), filesByUnit, properties);
            var resources = new HashSet<String>();
            var stringResources = new HashSet<String>();
            for (var record : Files.readAllLines(Path.of(args[4]), StandardCharsets.UTF_8)) {
                var fields = record.split("\t", -1);
                resources.add(fields[0]);
                if (fields[1].equals("1")) stringResources.add(fields[0]);
            }
            boolean directoryReadOnlyInSnapshot = !hasDirectoryWriter(trees, units);
            var callers = callerSites(trees, filesByUnit);
            for (var unit : units) {
                if (unit.getSourceFile().toUri().equals(primary.toUri())) {
                    new Sites(unit, trees, types, sourceNames, factory, resources, stringResources,
                              directoryReadOnlyInSnapshot, callers).scan(unit, null);
                }
            }
        }
    }

    private static List<TreePath> callerSites(Trees trees, Map<CompilationUnitTree, String> units) throws java.io.IOException {
        var index = System.getProperty("command.snapshotCallerSites");
        if (index == null) return List.of();
        var allowed = Set.copyOf(Files.readAllLines(Path.of(index), StandardCharsets.UTF_8));
        var result = new java.util.ArrayList<TreePath>();
        for (var entry : units.entrySet()) {
            if (entry.getValue().equals("F0")) continue;
            var unit = entry.getKey();
            new TreePathScanner<Void, Void>() {
                @Override public Void visitMethodInvocation(MethodInvocationTree tree, Void unused) {
                    long offset = trees.getSourcePositions().getStartPosition(unit, tree);
                    if (offset >= 0 && allowed.contains(entry.getValue() + "\t" + unit.getLineMap().getLineNumber(offset))) {
                        result.add(getCurrentPath());
                    }
                    return super.visitMethodInvocation(tree, unused);
                }
            }.scan(unit, null);
        }
        return result;
    }
}

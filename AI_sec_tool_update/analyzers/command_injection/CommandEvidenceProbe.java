import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HashMap;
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
        "getParameter", "getParameterValues", "getParameterMap", "getHeader", "getHeaders",
        "getQueryString", "getRequestURI", "getPathInfo", "getReader", "getInputStream");

    static boolean isHttpRead(String owner, String method) {
        return REQUEST_TYPES.contains(owner) && REQUEST_READS.contains(method);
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
        private final CompilationUnitTree unit;
        private final Trees trees;
        private final Types types;
        private final SourcePositions positions;
        private final Map<Object, Integer> bindings = new HashMap<>();
        private final Map<Tree, Integer> scopes = new IdentityHashMap<>();
        private final CommandValueEvidence values;

        Sites(CompilationUnitTree unit, Trees trees, Types types, Map<java.net.URI, String> sourceNames) {
            this.unit = unit;
            this.trees = trees;
            this.types = types;
            this.positions = trees.getSourcePositions();
            this.values = Boolean.getBoolean("command.valueEvidence")
                ? new CommandValueEvidence(trees, this::firstLine, sourceNames) : null;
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
            for (int i = 3; i < args.length; i++) {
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
            for (var unit : units) {
                if (unit.getSourceFile().toUri().equals(primary.toUri())) {
                    new Sites(unit, Trees.instance(task), task.getTypes(), sourceNames).scan(unit, null);
                }
            }
        }
    }
}

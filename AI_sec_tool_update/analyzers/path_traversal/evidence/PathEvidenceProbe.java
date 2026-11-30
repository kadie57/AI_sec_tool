import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import javax.lang.model.element.*;
import javax.lang.model.util.Types;
import javax.tools.*;

/** Reports typed API locations and bounded local path use. Never runs the input. */
public class PathEvidenceProbe {
    private static final Set<String> SOURCE_VALUE_TYPES = Set.of(
        "java.lang.String", "java.nio.file.Path", "java.io.File", "java.net.URI");
    private static final Set<String> REQUEST_TYPES = Set.of(
        "javax.servlet.ServletRequest", "javax.servlet.http.HttpServletRequest",
        "jakarta.servlet.ServletRequest", "jakarta.servlet.http.HttpServletRequest",
        "javax.servlet.http.Cookie", "jakarta.servlet.http.Cookie");
    private static final Set<String> REQUEST_READS = Set.of(
        "getParameter", "getParameterValues", "getParameterNames", "getParameterMap",
        "getHeader", "getHeaders", "getHeaderNames", "getQueryString", "getRequestURI",
        "getPathInfo", "getCookies", "getValue", "getReader", "getInputStream");
    private static final Set<String> FILE_READS = Set.of(
        "newInputStream", "newBufferedReader", "readAllBytes", "readAllLines", "readString",
        "lines", "list", "walk", "readAttributes");
    private static final Set<String> FILE_WRITES = Set.of(
        "newOutputStream", "newBufferedWriter", "write", "writeString", "createFile",
        "createDirectory", "createDirectories", "delete", "deleteIfExists");
    private static final Set<String> PATH_BUILD = Set.of("of", "resolve", "resolveSibling", "toAbsolutePath");
    private static final Set<String> FILE_METADATA = Set.of(
        "exists", "notExists", "isFile", "isDirectory", "isRegularFile", "isSymbolicLink", "size", "length");

    static String role(String owner, String name) {
        if (REQUEST_TYPES.contains(owner) && REQUEST_READS.contains(name)) return "external_input_api";
        if (name.equals("<init>")) {
            return switch (owner) {
                case "java.io.File", "java.net.URI" -> "path_construction";
                case "java.io.FileInputStream", "java.io.FileReader" -> "file_read";
                case "java.io.FileOutputStream", "java.io.FileWriter" -> "file_write";
                case "java.io.RandomAccessFile" -> "file_io";
                default -> null;
            };
        }
        if (owner.equals("java.nio.file.Files")) {
            if (FILE_READS.contains(name)) return "file_read";
            if (FILE_WRITES.contains(name)) return "file_write";
            if (Set.of("copy", "move", "newByteChannel").contains(name)) return "file_io";
            if (FILE_METADATA.contains(name)) return "file_metadata";
        }
        if (owner.equals("java.io.File")) {
            if (FILE_METADATA.contains(name)) return "file_metadata";
            return switch (name) {
                case "getCanonicalFile", "getCanonicalPath" -> "canonicalization";
                case "toPath", "toURI", "getAbsolutePath", "getAbsoluteFile" -> "path_construction";
                default -> null;
            };
        }
        if (owner.equals("java.nio.file.Path")) {
            if (PATH_BUILD.contains(name)) return "path_construction";
            return switch (name) {
                case "normalize" -> "lexical_normalization";
                case "toRealPath" -> "canonicalization";
                case "startsWith" -> "path_prefix_check";
                case "getFileName" -> "basename_extraction";
                default -> null;
            };
        }
        if (owner.equals("java.nio.file.Paths") && name.equals("get")) return "path_construction";
        if (owner.equals("java.lang.String") && name.equals("startsWith")) return "string_prefix_check";
        return null;
    }

    record Site(int id, String role, String owner, String method, List<String> parameters, long line) {}
    private record LibraryRead(String contract, String origin, long line) {}

    private static class Sites extends TreePathScanner<Void, Void> {
        private final CompilationUnitTree unit;
        private final Trees trees;
        private final Types types;
        private final SourcePositions positions;
        private final Map<CompilationUnitTree, String> projectFiles;
        private final PathFactoryDispatch dispatch;
        private final boolean sourceCandidates;
        private final boolean libraryCandidates;
        private final CharSequence source;
        private final Map<Tree, Site> calls = new IdentityHashMap<>();
        private final List<TreePath> methods = new ArrayList<>();

        Sites(CompilationUnitTree unit, Trees trees, Types types, Map<CompilationUnitTree, String> projectFiles,
              PathFactoryDispatch dispatch, boolean sourceCandidates, boolean libraryCandidates)
                throws java.io.IOException {
            this.unit = unit;
            this.trees = trees;
            this.types = types;
            this.positions = trees.getSourcePositions();
            this.projectFiles = projectFiles;
            this.dispatch = dispatch;
            this.sourceCandidates = sourceCandidates;
            this.libraryCandidates = libraryCandidates;
            this.source = projectFiles == null ? "" : unit.getSourceFile().getCharContent(true);
        }

        private long line(long position) {
            return position < 0 ? -1 : unit.getLineMap().getLineNumber(position);
        }

        private long firstLine(Tree tree) { return line(positions.getStartPosition(unit, tree)); }
        private long lastLine(Tree tree) {
            long end = positions.getEndPosition(unit, tree);
            return line(end - 1);
        }

        private TreePath enclosingMethod(TreePath path) {
            while (path != null && !(path.getLeaf() instanceof MethodTree)) path = path.getParentPath();
            return path;
        }

        private boolean writesLocal(TreePath scope, Element local) {
            return Boolean.TRUE.equals(new TreePathScanner<Boolean, Void>() {
                private boolean writes(ExpressionTree tree) {
                    return local.equals(trees.getElement(new TreePath(getCurrentPath(), tree)));
                }

                @Override public Boolean visitAssignment(AssignmentTree tree, Void unused) {
                    return writes(tree.getVariable()) || Boolean.TRUE.equals(super.visitAssignment(tree, unused));
                }

                @Override public Boolean visitCompoundAssignment(CompoundAssignmentTree tree, Void unused) {
                    return writes(tree.getVariable()) || Boolean.TRUE.equals(super.visitCompoundAssignment(tree, unused));
                }

                @Override public Boolean reduce(Boolean left, Boolean right) {
                    return Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right);
                }
            }.scan(scope, null));
        }

        private TreePath precedingAssignment(TreePath use, VariableElement variable) {
            // Only use a straight-line assignment in the same block as the read.
            // A write inside an intervening branch, loop or expression is ambiguous.
            var statement = use;
            while (statement.getParentPath() != null
                    && !(statement.getParentPath().getLeaf() instanceof BlockTree)) {
                if (statement.getLeaf() instanceof MethodTree || statement.getLeaf() instanceof ClassTree
                        || statement.getLeaf() instanceof LambdaExpressionTree) return null;
                statement = statement.getParentPath();
            }
            var block = statement.getParentPath();
            if (block == null || writesLocal(statement, variable)) return null;
            var siblings = ((BlockTree) block.getLeaf()).getStatements();
            for (int i = siblings.indexOf(statement.getLeaf()) - 1; i >= 0; i--) {
                var sibling = new TreePath(block, siblings.get(i));
                if (variable.equals(trees.getElement(sibling))) break;
                if (!writesLocal(sibling, variable)) continue;
                if (sibling.getLeaf() instanceof ExpressionStatementTree expression
                        && expression.getExpression() instanceof AssignmentTree assignment) {
                    var assignmentPath = new TreePath(sibling, assignment);
                    if (variable.equals(trees.getElement(new TreePath(assignmentPath, assignment.getVariable())))) {
                        var value = new TreePath(assignmentPath, assignment.getExpression());
                        if (!writesLocal(value, variable)) return value;
                    }
                }
                break;
            }
            return null;
        }

        private TreePath stableValue(TreePath path, int depth) {
            while (path.getLeaf() instanceof ParenthesizedTree parens) {
                path = new TreePath(path, parens.getExpression());
            }
            if (depth == 0) return path;
            if (path.getLeaf() instanceof IdentifierTree && trees.getElement(path) instanceof VariableElement variable
                    && (variable.getKind() == ElementKind.LOCAL_VARIABLE
                        || variable.getKind() == ElementKind.RESOURCE_VARIABLE)) {
                var declaration = trees.getPath(variable);
                var method = enclosingMethod(path);
                var declaredIn = enclosingMethod(declaration);
                if (declaration != null && method != null && declaration.getCompilationUnit() == unit
                        && declaredIn != null && declaredIn.getLeaf() == method.getLeaf()
                        && declaration.getLeaf() instanceof VariableTree tree
                        && positions.getStartPosition(unit, tree) < positions.getStartPosition(unit, path.getLeaf())) {
                    var assignment = precedingAssignment(path, variable);
                    if (assignment != null) return stableValue(assignment, depth - 1);
                    if (tree.getInitializer() != null && !writesLocal(method, variable)) {
                        return stableValue(new TreePath(declaration, tree.getInitializer()), depth - 1);
                    }
                }
            }
            return path;
        }

        private String declaringType(Element member) {
            return member != null && member.getEnclosingElement() instanceof TypeElement owner
                ? owner.getQualifiedName().toString() : "";
        }

        private LibraryRead readOrigin(String contract, TreePath input, int depth) {
            if (depth == 0) return new LibraryRead(contract, "unresolved", 0);
            var value = stableValue(input, depth);
            var element = trees.getElement(value);
            long line = firstLine(value.getLeaf());
            if (line < 1) return new LibraryRead(contract, "unresolved", 0);
            if ((value.getLeaf() instanceof MemberSelectTree || value.getLeaf() instanceof IdentifierTree)
                    && declaringType(element).equals("java.lang.System")
                    && element.getSimpleName().contentEquals("in")) {
                return new LibraryRead(contract, "standard_input", line);
            }
            if (value.getLeaf() instanceof MethodInvocationTree && declaringType(element).equals("java.lang.System")
                    && element.getSimpleName().contentEquals("console")) {
                return new LibraryRead(contract, "console", line);
            }
            if (value.getLeaf() instanceof NewClassTree creation && creation.getClassBody() == null
                    && element instanceof ExecutableElement ctor && !creation.getArguments().isEmpty()) {
                String owner = declaringType(ctor);
                String firstType = types.erasure(ctor.getParameters().get(0).asType()).toString();
                if (owner.equals("java.io.StringReader")
                        || (owner.equals("java.util.Scanner") && firstType.equals("java.lang.String"))) {
                    return new LibraryRead(contract, "in_memory", line);
                }
                if (Set.of("java.io.FileReader", "java.io.FileInputStream").contains(owner)
                        || (owner.equals("java.util.Scanner")
                        && Set.of("java.io.File", "java.nio.file.Path").contains(firstType))) {
                    return new LibraryRead(contract, "file_content", line);
                }
                if (Set.of("java.io.BufferedReader", "java.io.InputStreamReader", "java.util.Scanner").contains(owner)) {
                    return readOrigin(contract, new TreePath(value, creation.getArguments().get(0)), depth - 1);
                }
            }
            return new LibraryRead(contract, "unresolved", line);
        }

        private LibraryRead libraryRead(TreePath path, MethodInvocationTree call, String owner, String name) {
            if (owner.equals("java.nio.file.Files") && name.equals("readString")) {
                return new LibraryRead("file_text", "file_content", firstLine(call.getArguments().get(0)));
            }
            String contract = switch (owner) {
                case "java.util.Scanner" -> Set.of("nextLine", "next").contains(name) ? "scanner_text" : null;
                case "java.io.BufferedReader" -> name.equals("readLine") ? "buffered_line" : null;
                case "java.io.Console" -> name.equals("readLine") ? "console_line" : null;
                default -> null;
            };
            if (contract == null || !(call.getMethodSelect() instanceof MemberSelectTree member)) return null;
            var receiver = new TreePath(new TreePath(path, member), member.getExpression());
            var value = stableValue(receiver, 4);
            var element = trees.getElement(value);
            boolean constructed = value.getLeaf() instanceof NewClassTree created && created.getClassBody() == null
                && declaringType(element).equals(owner);
            boolean console = owner.equals("java.io.Console") && value.getLeaf() instanceof MethodInvocationTree
                && declaringType(element).equals("java.lang.System") && element.getSimpleName().contentEquals("console");
            if (constructed || console) {
                return readOrigin(contract, value, 5);
            }
            return new LibraryRead(contract, "unresolved", 0);
        }

        private void recordSourceCandidate(MethodInvocationTree call) {
            var path = getCurrentPath();
            if (!(trees.getElement(path) instanceof ExecutableElement target)
                    || !(target.getEnclosingElement() instanceof TypeElement type)) return;
            var definition = trees.getPath(target);
            String owner = type.getQualifiedName().toString();
            String name = target.getSimpleName().toString();
            String returns = types.erasure(target.getReturnType()).toString();
            if (owner.isEmpty() || !SOURCE_VALUE_TYPES.contains(returns)) return;
            if (definition == null) {
                if (libraryCandidates) {
                    var library = libraryRead(path, call, owner, name);
                    if (library != null) emitSourceCandidate(call, target, returns, library, null);
                }
                return;
            }
            if (role(owner, name) != null || !projectFiles.containsKey(definition.getCompilationUnit())
                    || !(definition.getLeaf() instanceof MethodTree method) || method.getBody() == null) return;
            boolean bound = target.getModifiers().stream().anyMatch(modifier -> modifier == Modifier.STATIC
                || modifier == Modifier.PRIVATE || modifier == Modifier.FINAL) || type.getModifiers().contains(Modifier.FINAL);
            if (!bound && call.getMethodSelect() instanceof MemberSelectTree member
                    && member.getExpression() instanceof NewClassTree creation && creation.getClassBody() == null) {
                var receiver = new TreePath(new TreePath(path, member), creation);
                var receiverType = trees.getTypeMirror(receiver);
                bound = receiverType != null && types.isSameType(types.erasure(receiverType), types.erasure(type.asType()));
            }
            if (!bound) return;
            emitSourceCandidate(call, target, returns, null, definition);
        }

        private void emitSourceCandidate(MethodInvocationTree call, ExecutableElement target, String returns,
                                         LibraryRead library, TreePath definition) {
            long start = positions.getStartPosition(unit, call), end = positions.getEndPosition(unit, call);
            if (start < 0 || end <= start || end > source.length() || end - start > 360 || firstLine(call) < 1) return;
            String params = target.getParameters().stream().map(param -> types.erasure(param.asType()).toString())
                .collect(Collectors.joining(","));
            String code = Base64.getEncoder().encodeToString(
                source.subSequence((int) start, (int) end).toString().getBytes(StandardCharsets.UTF_8));
            String identity = String.join("\t", declaringType(target), target.getSimpleName().toString(), params, returns)
                + "\t" + firstLine(call) + "\t" + lastLine(call) + "\t" + unit.getLineMap().getColumnNumber(start);
            if (library != null) {
                System.out.printf("LIBRARY_SOURCE_CANDIDATE\t%s\t%s\t%s\t%d\t%s%n",
                    identity, library.contract(), library.origin(), library.line(), code);
                return;
            }
            var declaringUnit = definition.getCompilationUnit();
            long first = positions.getStartPosition(declaringUnit, definition.getLeaf());
            long last = positions.getEndPosition(declaringUnit, definition.getLeaf());
            if (first < 0 || last <= first) return;
            long definitionStart = declaringUnit.getLineMap().getLineNumber(first);
            long definitionEnd = declaringUnit.getLineMap().getLineNumber(last - 1);
            if (definitionEnd - definitionStart > 24) return;
            System.out.printf("SOURCE_CANDIDATE\t%s\t%s\t%d\t%d\t%s%n",
                identity, projectFiles.get(declaringUnit), definitionStart, definitionEnd, code);
        }

        private void record(Tree call, List<? extends ExpressionTree> arguments) {
            var path = getCurrentPath();
            if (!(trees.getElement(path) instanceof ExecutableElement target)
                    || !(target.getEnclosingElement() instanceof TypeElement type)) return;
            String owner = type.getQualifiedName().toString();
            String name = target.getSimpleName().toString();
            String role = role(owner, name);
            if (role == null) return;
            Tree statement = call;
            Tree method = null;
            for (var parent = path.getParentPath(); parent != null; parent = parent.getParentPath()) {
                var tree = parent.getLeaf();
                if (statement == call && tree instanceof StatementTree) statement = tree;
                if (tree instanceof MethodTree) {
                    method = tree;
                    break;
                }
                if (tree instanceof ClassTree) break;
            }
            if (method == null || firstLine(call) < 1 || lastLine(statement) < 1) return;
            List<String> parameters = target.getParameters().stream().map(parameter -> types.erasure(parameter.asType()).toString())
                .toList();
            String argumentLines = arguments.stream().map(arg -> Long.toString(firstLine(arg)))
                .collect(Collectors.joining(","));
            int id = calls.size() + 1;
            calls.put(call, new Site(id, role, owner, name, parameters, firstLine(call)));
            System.out.printf("SITE\t%d\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s%n",
                id, role, owner, name, String.join(",", parameters), firstLine(call), lastLine(call),
                firstLine(statement), lastLine(statement), firstLine(method), lastLine(method), argumentLines);
            if (projectFiles != null && call instanceof NewClassTree) {
                long start = positions.getStartPosition(unit, call), end = positions.getEndPosition(unit, call);
                if (start >= 0 && end > start && end <= source.length()) {
                    String code = source.subSequence((int) start, (int) end).toString();
                    System.out.printf("CTOR\t%d\t%s%n", id,
                        Base64.getEncoder().encodeToString(code.getBytes(StandardCharsets.UTF_8)));
                }
            }
        }

        @Override public Void visitMethod(MethodTree method, Void unused) {
            if (method.getBody() != null) methods.add(getCurrentPath());
            return super.visitMethod(method, unused);
        }

        @Override public Void visitNewClass(NewClassTree call, Void unused) {
            record(call, call.getArguments());
            return super.visitNewClass(call, unused);
        }

        @Override public Void visitMethodInvocation(MethodInvocationTree call, Void unused) {
            record(call, call.getArguments());
            if (sourceCandidates) recordSourceCandidate(call);
            if (projectFiles != null && firstLine(call) > 0) {
                var operation = PathLocalFlow.collectionOperation(trees, getCurrentPath());
                if (operation != null) System.out.printf("COLLECTION\t%d\t%s%n", firstLine(call), operation.role);
            }
            return super.visitMethodInvocation(call, unused);
        }

        void reportPathUses() {
            for (var method : methods) new PathLocalFlow(trees, calls, this::firstLine, unit, projectFiles, dispatch).analyze(method);
        }
    }

    public static void main(String[] args) throws Exception {
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        boolean projectSites = Boolean.getBoolean("path.evidence.projectSites");
        boolean valueFacts = projectSites && Boolean.getBoolean("path.evidence.valueFacts");
        boolean sourceCandidates = valueFacts && Boolean.getBoolean("path.evidence.sourceCandidates");
        boolean libraryCandidates = sourceCandidates && Boolean.getBoolean("path.evidence.libraryCandidates");
        var inputs = new LinkedHashMap<Path, String>();
        if (projectSites) {
            for (String row : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
                String[] fields = row.split("\t", 2);
                inputs.put(Path.of(fields[1]), fields[0]);
            }
        } else {
            inputs.put(Path.of(args[0]), args[0]);
        }
        try (var files = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var units = files.getJavaFileObjectsFromPaths(inputs.keySet());
            var task = (JavacTask) compiler.getTask(null, files, diagnostics,
                List.of("-proc:none", "-classpath", args[1], "-sourcepath", args[2]), null, units);
            var parsed = task.parse();
            if (diagnostics.getDiagnostics().stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR)) {
                throw new IllegalArgumentException("Java syntax error in the verified source snapshot.");
            }
            task.analyze();
            long errors = diagnostics.getDiagnostics().stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR).count();
            System.out.printf("STATUS\t%d%n", errors);
            Map<CompilationUnitTree, String> projectFiles = valueFacts ? new IdentityHashMap<>() : null;
            PathFactoryDispatch dispatch = null;
            if (valueFacts) {
                for (var unit : parsed) projectFiles.put(unit, inputs.get(Path.of(unit.getSourceFile().toUri())));
                var properties = new HashMap<String, PathFactoryDispatch.Property>();
                if (args.length > 3) {
                    for (var row : Files.readAllLines(Path.of(args[3]), StandardCharsets.UTF_8)) {
                        var fields = row.split("\t", 4);
                        var file = fields[0];
                        var key = Path.of(file).getFileName() + ":" + fields[2];
                        var property = new PathFactoryDispatch.Property(file, Long.parseLong(fields[1]), fields[3]);
                        if (properties.putIfAbsent(key, property) != null) {
                            throw new IllegalArgumentException("Ambiguous pinned factory property: " + key);
                        }
                    }
                }
                dispatch = new PathFactoryDispatch(Trees.instance(task), task.getTypes(), task.getElements(),
                    projectFiles, properties);
            }
            for (var unit : parsed) {
                if (projectSites) {
                    System.out.printf("FILE\t%s%n", inputs.get(Path.of(unit.getSourceFile().toUri())));
                }
                var sites = new Sites(unit, Trees.instance(task), task.getTypes(), projectFiles, dispatch, sourceCandidates,
                    libraryCandidates);
                sites.scan(unit, null);
                if (!projectSites || valueFacts) sites.reportPathUses();
            }
        }
    }
}

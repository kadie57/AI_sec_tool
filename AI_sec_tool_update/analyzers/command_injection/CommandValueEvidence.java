import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.ToLongFunction;
import java.util.stream.Collectors;
import javax.lang.model.element.*;

/** Emits typed process operand evidence and the source coordinates used to derive it. */
final class CommandValueEvidence {
    private static final int MAX_ARGV_SLOTS = 8;
    private static final int MAX_CANDIDATE_STEPS = 12;
    private final Trees trees;
    private final ToLongFunction<Tree> line;
    private final CommandLocalFlow flow;
    private final java.util.Map<java.net.URI, String> sourceNames;

    CommandValueEvidence(Trees trees, ToLongFunction<Tree> line, java.util.Map<java.net.URI, String> sourceNames) {
        this.trees = trees;
        this.line = line;
        this.sourceNames = sourceNames;
        this.flow = new CommandLocalFlow(trees, sourceNames.keySet());
    }

    private static TreePath unwrap(TreePath path) {
        while (path.getLeaf() instanceof ParenthesizedTree parens) {
            path = new TreePath(path, parens.getExpression());
        }
        return path;
    }

    private static Tree enclosingScope(TreePath path) {
        for (var current = path; current != null; current = current.getParentPath()) {
            if (current.getLeaf() instanceof MethodTree || current.getLeaf() instanceof LambdaExpressionTree) {
                return current.getLeaf();
            }
        }
        return null;
    }

    private record Candidate(String role, long line) {}

    private void reportCandidateUpdates(TreePath expression, TreePath scope, Tree call, int index) {
        var argument = unwrap(expression);
        if (!(argument.getLeaf() instanceof IdentifierTree)
                || !(trees.getElement(argument) instanceof VariableElement symbol)
                || symbol.getKind() != ElementKind.LOCAL_VARIABLE) return;
        var declared = trees.getPath(symbol);
        if (declared == null || enclosingScope(declared) != scope.getLeaf()) return;

        var steps = new LinkedHashSet<Candidate>();
        var positions = trees.getSourcePositions();
        var unit = scope.getCompilationUnit();
        long sinkOffset = positions.getStartPosition(unit, call);
        if (declared.getLeaf() instanceof VariableTree variable && variable.getInitializer() != null) {
            steps.add(new Candidate("local_initialization", line.applyAsLong(variable)));
        }
        new TreePathScanner<Void, Void>() {
            private void add(String role, Tree node) {
                long coordinate = line.applyAsLong(node);
                if (coordinate > 0 && positions.getStartPosition(unit, node) < sinkOffset
                        && enclosingScope(getCurrentPath()) == scope.getLeaf()
                        && steps.size() < MAX_CANDIDATE_STEPS) steps.add(new Candidate(role, coordinate));
            }

            private boolean matches(TreePath path) {
                return symbol.equals(trees.getElement(unwrap(path)));
            }

            @Override public Void visitAssignment(AssignmentTree assignment, Void unused) {
                var left = unwrap(new TreePath(getCurrentPath(), assignment.getVariable()));
                if (matches(left)) add("local_assignment", assignment);
                if (left.getLeaf() instanceof ArrayAccessTree slot && matches(new TreePath(left, slot.getExpression()))) {
                    add("array_slot_write", assignment);
                }
                return super.visitAssignment(assignment, unused);
            }

            @Override public Void visitMethodInvocation(MethodInvocationTree invocation, Void unused) {
                var path = getCurrentPath();
                if (invocation.getMethodSelect() instanceof MemberSelectTree member
                        && trees.getElement(path) instanceof ExecutableElement method
                        && Set.of("java.util.List", "java.util.ArrayList").contains(method.getEnclosingElement().toString())
                        && matches(new TreePath(new TreePath(path, member), member.getExpression()))) {
                    add("list_call_" + method.getSimpleName(), invocation);
                }
                return super.visitMethodInvocation(invocation, unused);
            }
        }.scan(scope, null);
        for (var candidate : steps) System.out.printf("STEP\t%s\t%d\t%d%n", candidate.role(), candidate.line(), index);
    }

    private String coordinate(TreePath path) {
        var unit = path.getCompilationUnit();
        String file = sourceNames.get(unit.getSourceFile().toUri());
        long start = trees.getSourcePositions().getStartPosition(unit, path.getLeaf());
        return file == null || start < 0 ? "" : file + "@" + unit.getLineMap().getLineNumber(start);
    }

    private String branchCoordinate(TreePath path) {
        var unit = path.getCompilationUnit();
        long start = trees.getSourcePositions().getStartPosition(unit, path.getLeaf());
        return coordinate(path) + ":" + unit.getLineMap().getColumnNumber(start);
    }

    private String coordinates(Set<TreePath> paths) {
        return paths.stream().map(this::coordinate).filter(ref -> !ref.isEmpty()).distinct()
            .collect(Collectors.joining(","));
    }

    private void reportMethod(TreePath path) {
        var unit = path.getCompilationUnit();
        String file = sourceNames.get(unit.getSourceFile().toUri());
        long start = trees.getSourcePositions().getStartPosition(unit, path.getLeaf());
        long end = trees.getSourcePositions().getEndPosition(unit, path.getLeaf());
        if (file == null || file.equals("F0") || start < 0 || end <= start) return;
        System.out.printf("METHOD\t%s\t%d\t%d%n", file, unit.getLineMap().getLineNumber(start),
                          unit.getLineMap().getLineNumber(end - 1));
    }

    private String record(int index, int slot, String kind, CommandLocalFlow.Operand operand, String conditions) {
        var value = operand.value();
        String origin = flow.inputText(value) ? "http_input_in_value"
            : flow.fixedText(value) ? "fixed_text" : "unresolved";
        String source = coordinate(operand.expression());
        String sources = origin.equals("unresolved") ? "" : coordinates(value.sources());
        String steps = origin.equals("unresolved") ? "" : coordinates(value.steps());
        return String.join("\t", "VALUE", kind, Integer.toString(index), Integer.toString(slot),
                           origin, source, sources, steps, conditions);
    }

    void report(TreePath call, TreePath scope, String role, List<? extends ExpressionTree> arguments) {
        if (arguments.isEmpty() || role.equals("http_input") || role.equals("builder_start")) return;
        boolean runtime = role.startsWith("runtime_");
        boolean string = role.equals("runtime_string_exec");
        int count = runtime ? arguments.size() : 1;
        for (int index = 0; index < count; index++) {
            reportCandidateUpdates(new TreePath(call, arguments.get(index)), scope, call.getLeaf(), index);
        }
        var records = new LinkedHashSet<String>();
        for (var alternative : flow.arguments(call, scope, arguments, runtime, string, role.equals("builder_vector_config"))) {
            String conditions = alternative.conditions().stream()
                .map(condition -> branchCoordinate(condition.expression()) + ":" + condition.taken())
                .collect(Collectors.joining(","));
            for (int index = 0; index < count; index++) {
                var slots = alternative.operands().get(index);
                if (slots.isEmpty()) {
                    var untraced = new CommandLocalFlow.Operand(new TreePath(call, arguments.get(index)),
                                                               CommandLocalFlow.Value.unknown());
                    records.add(record(index, -1, index == 0 ? "command_vector" : "environment", untraced, conditions));
                    continue;
                }
                boolean vector = index == 0 ? !string : index == 1;
                for (int slot = 0; slot < Math.min(slots.size(), MAX_ARGV_SLOTS); slot++) {
                    String kind = switch (index) {
                        case 0 -> string ? "command_text" : slot == 0 ? "executable" : "argument";
                        case 1 -> "environment";
                        default -> "working_directory";
                    };
                    records.add(record(index, vector ? slot : -1, kind, slots.get(slot), conditions));
                }
            }
        }
        for (var record : records) System.out.println(record);
        flow.consultedMethods().forEach(this::reportMethod);
    }
}

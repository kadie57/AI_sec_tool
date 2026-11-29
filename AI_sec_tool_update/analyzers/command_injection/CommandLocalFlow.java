import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.util.*;
import javax.lang.model.element.*;
import javax.lang.model.type.DeclaredType;

/** Bounded, side-effect-free interpretation of Java source for review evidence. */
final class CommandLocalFlow {
    private static final int MAX_STATES = 12;
    private static final int MAX_DEPTH = 24;
    private static final int MAX_ELEMENTS = 16;
    private static final Object UNKNOWN = new Object();
    private static final Object FIXED_TEXT = new Object();
    private enum Input { TEXT, ARRAY, MAP }

    record Value(Object data, Set<TreePath> sources, Set<TreePath> steps) {
        static Value unknown() { return new Value(UNKNOWN, Set.of(), Set.of()); }

        static Value of(Object data, TreePath at) {
            return new Value(data, Set.of(), Set.of(at));
        }

        boolean known() { return data != UNKNOWN; }

        Value at(TreePath at) {
            return known() ? new Value(data, sources, union(steps, Set.of(at))) : this;
        }
    }

    private record Allocation(Tree tree, TypeElement type) {}
    record Condition(TreePath expression, boolean taken) {}
    record Operand(TreePath expression, Value value) {}
    record Alternative(List<Condition> conditions, List<List<Operand>> operands) {}

    private static final class State {
        final Map<Element, Value> variables = new HashMap<>();
        final Map<Allocation, List<Operand>> lists = new HashMap<>();
        final Map<Allocation, Map<String, Value>> maps = new HashMap<>();
        final List<Condition> conditions = new ArrayList<>();

        State copy() {
            var copy = new State();
            copy.variables.putAll(variables);
            copy.lists.putAll(lists);
            copy.maps.putAll(maps);
            copy.conditions.addAll(conditions);
            return copy;
        }

        void retainUnchanged(State possible) {
            variables.entrySet().removeIf(entry -> !Objects.equals(entry.getValue(), possible.variables.get(entry.getKey())));
            lists.entrySet().removeIf(entry -> !Objects.equals(entry.getValue(), possible.lists.get(entry.getKey())));
            maps.entrySet().removeIf(entry -> !Objects.equals(entry.getValue(), possible.maps.get(entry.getKey())));
        }

        void forget() {
            variables.clear();
            lists.clear();
            maps.clear();
        }

        void invalidate(Value value) {
            if (value.data() == Input.ARRAY || value.data() == Input.MAP) {
                variables.values().removeIf(stored -> stored.data() == value.data());
            }
            if (value.data() instanceof Allocation allocation) {
                lists.remove(allocation);
                maps.remove(allocation);
            }
        }

        Value assign(Element element, Value value) {
            if (element != null && (element.getKind() == ElementKind.LOCAL_VARIABLE
                    || element.getKind() == ElementKind.PARAMETER)) {
                variables.put(element, value);
            } else {
                invalidate(value);
            }
            return value;
        }
    }

    private final Trees trees;
    private final SourcePositions positions;
    private final Set<java.net.URI> availableSources;
    private final Map<Tree, TreePath> consultedMethods = new LinkedHashMap<>();

    CommandLocalFlow(Trees trees, Set<java.net.URI> availableSources) {
        this.trees = trees;
        this.positions = trees.getSourcePositions();
        this.availableSources = availableSources;
    }

    Collection<TreePath> consultedMethods() { return consultedMethods.values(); }

    static TreePath child(TreePath parent, Tree tree) { return new TreePath(parent, tree); }

    private static <T> Set<T> union(Set<T> left, Set<T> right) {
        var values = new LinkedHashSet<>(left);
        values.addAll(right);
        return values;
    }

    private static Value combine(Object data, Value left, Value right, TreePath at) {
        return new Value(data, union(left.sources(), right.sources()),
                         union(union(left.steps(), right.steps()), Set.of(at)));
    }

    private long start(TreePath path) {
        return positions.getStartPosition(path.getCompilationUnit(), path.getLeaf());
    }

    private boolean contains(TreePath parent, TreePath site) {
        long offset = start(site);
        return start(parent) <= offset
            && offset < positions.getEndPosition(parent.getCompilationUnit(), parent.getLeaf());
    }

    private List<State> before(TreePath scope, TreePath call) {
        if (scope.getLeaf() instanceof MethodTree method && method.getBody() != null) {
            return block(child(scope, method.getBody()), List.of(new State()), call, null, MAX_DEPTH);
        }
        if (scope.getLeaf() instanceof LambdaExpressionTree lambda && lambda.getBody() instanceof BlockTree body) {
            return block(child(scope, body), List.of(new State()), call, null, MAX_DEPTH);
        }
        return List.of(new State());
    }

    private List<State> block(TreePath block, List<State> states, TreePath stop, List<Value> returns, int depth) {
        if (depth <= 0) return List.of(new State());
        for (var statement : ((BlockTree) block.getLeaf()).getStatements()) {
            var path = child(block, statement);
            if (stop != null && contains(path, stop)) return inside(path, states, stop, depth - 1);
            states = step(path, states, returns, depth - 1);
            if (states.isEmpty()) break;
        }
        return stop == null ? states : List.of();
    }

    private List<State> inside(TreePath path, List<State> states, TreePath stop, int depth) {
        if (depth <= 0) return List.of(new State());
        if (path.getLeaf() instanceof BlockTree) return block(path, states, stop, null, depth);
        if (path.getLeaf() instanceof TryTree attempt && attempt.getResources().isEmpty()) {
            var body = child(path, attempt.getBlock());
            if (contains(body, stop)) return block(body, states, stop, null, depth);
        }
        if (path.getLeaf() instanceof IfTree branch) {
            var yes = child(path, branch.getThenStatement());
            var no = branch.getElseStatement() == null ? null : child(path, branch.getElseStatement());
            if (contains(yes, stop)) return inside(yes, select(path, branch, states, true, depth), stop, depth - 1);
            if (no != null && contains(no, stop)) {
                return inside(no, select(path, branch, states, false, depth), stop, depth - 1);
            }
        }
        if (path.getLeaf() instanceof VariableTree variable && direct(variable.getInitializer(), stop.getLeaf())) return states;
        if (path.getLeaf() instanceof ExpressionStatementTree expression
                && direct(expression.getExpression(), stop.getLeaf())) return states;
        if (path.getLeaf() instanceof ReturnTree returned && direct(returned.getExpression(), stop.getLeaf())) return states;
        return List.of(new State());
    }

    private boolean direct(Tree expression, Tree target) {
        if (expression == target) return true;
        if (expression instanceof ParenthesizedTree grouping) return direct(grouping.getExpression(), target);
        if (expression instanceof TypeCastTree cast) return direct(cast.getExpression(), target);
        if (expression instanceof AssignmentTree assignment && assignment.getVariable() instanceof IdentifierTree) {
            return direct(assignment.getExpression(), target);
        }
        if (expression instanceof MethodInvocationTree call && call.getMethodSelect() instanceof MemberSelectTree member) {
            return direct(member.getExpression(), target);
        }
        return false;
    }

    private List<State> select(TreePath path, IfTree branch, List<State> states, boolean taken, int depth) {
        if (depth <= 0) return List.of(new State());
        var result = new ArrayList<State>();
        var condition = child(path, branch.getCondition());
        for (var state : states) {
            var copy = state.copy();
            var value = value(condition, copy, depth - 1);
            if (value.data() instanceof Boolean known && known != taken) continue;
            if (!(value.data() instanceof Boolean)) copy.conditions.add(new Condition(condition, taken));
            result.add(copy);
        }
        return result;
    }

    private List<State> step(TreePath path, List<State> states, List<Value> returns, int depth) {
        if (states.isEmpty()) return states;
        if (depth <= 0) {
            if (returns != null) returns.add(Value.unknown());
            return List.of(new State());
        }
        var tree = path.getLeaf();
        if (tree instanceof BlockTree) return block(path, states, null, returns, depth);
        if (tree instanceof IfTree branch) {
            var yes = step(child(path, branch.getThenStatement()),
                           select(path, branch, states, true, depth), returns, depth - 1);
            var no = select(path, branch, states, false, depth);
            if (branch.getElseStatement() != null) {
                no = step(child(path, branch.getElseStatement()), no, returns, depth - 1);
            }
            var alternatives = new ArrayList<>(yes);
            alternatives.addAll(no);
            return alternatives.size() <= MAX_STATES ? alternatives : List.of(new State());
        }
        if (tree instanceof SwitchTree choice) {
            var alternatives = new ArrayList<State>();
            for (var state : states) alternatives.addAll(switchCase(path, choice, state, returns, depth));
            return alternatives.size() <= MAX_STATES ? alternatives : List.of(new State());
        }
        if (tree instanceof ReturnTree exit) {
            if (returns != null && exit.getExpression() != null) {
                for (var state : states) returns.add(value(child(path, exit.getExpression()), state, depth).at(path));
            }
            return List.of();
        }
        if (tree instanceof ThrowTree) return List.of();
        for (var state : states) {
            if (tree instanceof VariableTree variable) {
                var initial = variable.getInitializer() == null ? Value.unknown()
                    : value(child(path, variable.getInitializer()), state, depth).at(path);
                state.assign(trees.getElement(path), initial);
            } else if (tree instanceof ExpressionStatementTree expression) {
                value(child(path, expression.getExpression()), state, depth);
            } else if (!(tree instanceof EmptyStatementTree)) {
                state.forget();
                if (returns != null) returns.add(Value.unknown());
            }
        }
        return states;
    }

    private List<State> switchCase(TreePath path, SwitchTree choice, State state, List<Value> returns, int depth) {
        var selector = value(child(path, choice.getExpression()), state, depth);
        if (selector.data() instanceof Character || selector.data() instanceof Number || selector.data() instanceof String) {
            int selected = -1;
            int fallback = -1;
            var cases = choice.getCases();
            for (int i = 0; i < cases.size(); i++) {
                var item = cases.get(i);
                if (item.getCaseKind() != CaseTree.CaseKind.STATEMENT
                        || item.getStatements().stream().anyMatch(statement -> !straightSwitchStatement(statement))
                        || item.getExpressions().stream().anyMatch(label -> !(label instanceof LiteralTree))) break;
                if (item.getExpressions().isEmpty()) fallback = i;
                for (var label : item.getExpressions()) {
                    if (label instanceof LiteralTree literal && Objects.equals(literal.getValue(), selector.data())) {
                        selected = i;
                    }
                }
                if (i + 1 == cases.size()) {
                    var states = List.of(state);
                    for (int j = selected < 0 ? fallback : selected; j >= 0 && j < cases.size(); j++) {
                        var itemPath = child(path, cases.get(j));
                        for (var statement : cases.get(j).getStatements()) {
                            if (statement instanceof BreakTree jump && jump.getLabel() == null) return states;
                            states = step(child(itemPath, statement), states, returns, depth - 1);
                        }
                    }
                    return states;
                }
            }
        }
        state.forget();
        if (returns != null) returns.add(Value.unknown());
        return List.of(state);
    }

    private boolean straightSwitchStatement(StatementTree tree) {
        return tree instanceof BreakTree jump ? jump.getLabel() == null
            : tree instanceof VariableTree || tree instanceof ExpressionStatementTree
              || tree instanceof ReturnTree || tree instanceof ThrowTree || tree instanceof EmptyStatementTree;
    }

    private Value value(TreePath path, State state, int depth) {
        if (depth <= 0) return Value.unknown();
        var tree = path.getLeaf();
        if (tree instanceof ParenthesizedTree grouping) return value(child(path, grouping.getExpression()), state, depth - 1);
        if (tree instanceof TypeCastTree cast) return value(child(path, cast.getExpression()), state, depth - 1).at(path);
        if (tree instanceof LiteralTree literal) return Value.of(literal.getValue(), path);
        if (tree instanceof IdentifierTree) {
            return state.variables.getOrDefault(trees.getElement(path), Value.unknown()).at(path);
        }
        if (tree instanceof AssignmentTree assignment) {
            var left = child(path, assignment.getVariable());
            Value writtenArray = Value.unknown();
            if (left.getLeaf() instanceof ArrayAccessTree slot) {
                writtenArray = value(child(left, slot.getExpression()), state, depth - 1);
                value(child(left, slot.getIndex()), state, depth - 1);
            } else if (left.getLeaf() instanceof MemberSelectTree field) {
                value(child(left, field.getExpression()), state, depth - 1);
            }
            var assigned = value(child(path, assignment.getExpression()), state, depth - 1).at(path);
            state.invalidate(writtenArray);
            return state.assign(trees.getElement(left), assigned);
        }
        if (tree instanceof NewClassTree allocation) {
            return allocate(path, allocation, state, depth - 1);
        }
        if (tree instanceof NewArrayTree array && array.getInitializers() != null
                && array.getInitializers().size() <= MAX_ELEMENTS) {
            var allocation = new Allocation(tree, null);
            state.lists.put(allocation, operands(path, array.getInitializers(), state, depth - 1));
            return Value.of(allocation, path);
        }
        if (tree instanceof ArrayAccessTree access) {
            var array = value(child(path, access.getExpression()), state, depth - 1);
            var index = value(child(path, access.getIndex()), state, depth - 1);
            if (array.data() == Input.ARRAY && type(path, "java.lang.String")) {
                return new Value(Input.TEXT, array.sources(), array.steps()).at(path);
            }
            return listRead(array, index, state, path);
        }
        if (tree instanceof MethodInvocationTree call) return invocation(path, call, state, depth - 1);
        if (tree instanceof BinaryTree binary && binary.getKind() == Tree.Kind.PLUS && type(path, "java.lang.String")) {
            var left = value(child(path, binary.getLeftOperand()), state, depth - 1);
            var right = value(child(path, binary.getRightOperand()), state, depth - 1);
            if (left.data() instanceof String l && right.data() instanceof String r) return combine(l + r, left, right, path);
            if (fixedText(left) && fixedText(right)) return combine(FIXED_TEXT, left, right, path);
            if (left.data() == Input.TEXT || right.data() == Input.TEXT) return combine(Input.TEXT, left, right, path);
            return Value.unknown();
        }
        if (tree instanceof BinaryTree comparison
                && (tree.getKind() == Tree.Kind.EQUAL_TO || tree.getKind() == Tree.Kind.NOT_EQUAL_TO)
                && (comparison.getLeftOperand().getKind() == Tree.Kind.NULL_LITERAL
                    || comparison.getRightOperand().getKind() == Tree.Kind.NULL_LITERAL)) {
            var left = value(child(path, comparison.getLeftOperand()), state, depth - 1);
            var right = value(child(path, comparison.getRightOperand()), state, depth - 1);
            if (left.known() && right.known() && !(left.data() instanceof Input) && !(right.data() instanceof Input)) {
                boolean equal = left.data() == null && right.data() == null;
                return combine(equal == (tree.getKind() == Tree.Kind.EQUAL_TO), left, right, path);
            }
            return Value.unknown();
        }
        if (tree instanceof BinaryTree || tree instanceof UnaryTree) {
            // Expressions outside the supported value rules can still contain writes and calls.
            forgetOnEffects(path, state, depth - 1);
            return Value.unknown();
        }
        if (tree instanceof MemberSelectTree) {
            forgetOnEffects(path, state, depth - 1);
            return Value.unknown();
        }
        state.forget();
        return Value.unknown();
    }

    private void forgetOnEffects(TreePath path, State state, int depth) {
        new TreeScanner<Void, Void>() {
            @Override public Void visitAssignment(AssignmentTree tree, Void unused) { state.forget(); return null; }
            @Override public Void visitCompoundAssignment(CompoundAssignmentTree tree, Void unused) { state.forget(); return null; }
            @Override public Void visitUnary(UnaryTree tree, Void unused) {
                switch (tree.getKind()) {
                    case PREFIX_INCREMENT, PREFIX_DECREMENT, POSTFIX_INCREMENT, POSTFIX_DECREMENT -> state.forget();
                    default -> { return super.visitUnary(tree, unused); }
                }
                return null;
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree tree, Void unused) {
                // Evaluate side effects through the typed invocation handler.
                var call = TreePath.getPath(path, tree);
                var possible = state.copy();
                invocation(call, tree, possible, depth);
                state.retainUnchanged(possible);
                return null;
            }
            @Override public Void visitNewClass(NewClassTree tree, Void unused) {
                var possible = state.copy();
                allocate(TreePath.getPath(path, tree), tree, possible, depth);
                state.retainUnchanged(possible);
                return null;
            }
        }.scan(path.getLeaf(), null);
    }

    private boolean type(TreePath path, String expected) {
        var type = trees.getTypeMirror(path);
        return type != null && type.toString().equals(expected);
    }

    private Value allocate(TreePath path, NewClassTree call, State state, int depth) {
        if (depth <= 0) {
            state.forget();
            return Value.unknown();
        }
        if (call.getEnclosingExpression() != null) {
            value(child(path, call.getEnclosingExpression()), state, depth - 1);
        }
        var args = operands(path, call.getArguments(), state, depth);
        args.forEach(arg -> state.invalidate(arg.value()));
        if (call.getClassBody() != null) return Value.unknown();
        if (!(trees.getElement(path) instanceof ExecutableElement constructor)
                || !(constructor.getEnclosingElement() instanceof TypeElement type)) return Value.unknown();
        var allocation = new Allocation(path.getLeaf(), type);
        if (args.isEmpty() && type.getQualifiedName().contentEquals("java.util.ArrayList")) {
            state.lists.put(allocation, List.of());
        }
        if (args.isEmpty() && type.getQualifiedName().contentEquals("java.util.HashMap")) {
            state.maps.put(allocation, Map.of());
        }
        return Value.of(allocation, path);
    }

    private List<Operand> operands(TreePath path, List<? extends ExpressionTree> expressions, State state, int depth) {
        var result = new ArrayList<Operand>();
        for (var expression : expressions) {
            var argument = child(path, expression);
            result.add(new Operand(argument, value(argument, state, depth)));
        }
        return result;
    }

    private Value listRead(Value receiver, Value index, State state, TreePath path) {
        if (receiver.data() instanceof Allocation allocation && index.data() instanceof Integer slot) {
            var list = state.lists.get(allocation);
            if (list != null && 0 <= slot && slot < list.size()) return list.get(slot).value().at(path);
        }
        return Value.unknown();
    }

    private Value collectionCall(TreePath path, ExecutableElement method, String name,
                                 Value receiver, List<Operand> args, State state) {
        if (!(receiver.data() instanceof Allocation allocation)) return null;
        var list = state.lists.get(allocation);
        var map = state.maps.get(allocation);
        if (args.size() == 1 && list != null) {
            var index = args.get(0).value();
            if (name.equals("get")) return listRead(receiver, index, state, path);
            if (allocation.type() == null) return null;
            var changed = new ArrayList<>(list);
            if (name.equals("add") && list.size() < MAX_ELEMENTS && !(index.data() instanceof Allocation)) {
                changed.add(new Operand(args.get(0).expression(), index.at(path)));
                state.lists.put(allocation, changed);
                return Value.of(true, path);
            }
            if (name.equals("remove") && method.getParameters().get(0).asType().toString().equals("int")
                    && index.data() instanceof Integer slot && 0 <= slot && slot < list.size()) {
                var removed = changed.remove((int) slot);
                changed.replaceAll(item -> new Operand(item.expression(), item.value().at(path)));
                state.lists.put(allocation, changed);
                return removed.value().at(path);
            }
        }
        if (map != null && !args.isEmpty() && args.get(0).value().data() instanceof String key) {
            if (name.equals("get") && args.size() == 1) {
                return map.getOrDefault(key, Value.of(null, path)).at(path);
            }
            if (name.equals("put") && args.size() == 2 && map.size() < MAX_ELEMENTS
                    && !(args.get(1).value().data() instanceof Allocation)) {
                var changed = new HashMap<>(map);
                var previous = changed.put(key, args.get(1).value().at(path));
                state.maps.put(allocation, changed);
                return previous == null ? Value.of(null, path) : previous;
            }
        }
        return null;
    }

    private Value invocation(TreePath path, MethodInvocationTree call, State state, int depth) {
        if (depth <= 0) {
            state.forget();
            return Value.unknown();
        }
        var member = call.getMethodSelect();
        var receiver = member instanceof MemberSelectTree select
            ? value(child(child(path, member), select.getExpression()), state, depth) : Value.unknown();
        var args = operands(path, call.getArguments(), state, depth);
        if (trees.getElement(path) instanceof ExecutableElement method) {
            String owner = method.getEnclosingElement().toString();
            String name = method.getSimpleName().toString();
            if (CommandEvidenceProbe.isHttpRead(owner, name)) {
                var input = switch (name) {
                    case "getParameterMap" -> Input.MAP;
                    case "getParameterValues" -> Input.ARRAY;
                    default -> type(path, "java.lang.String") ? Input.TEXT : null;
                };
                if (input != null) return new Value(input, Set.of(path), Set.of(path));
            }
            if (owner.equals("java.util.Map") && receiver.data() == Input.MAP) {
                if (name.equals("get")) return new Value(Input.ARRAY, receiver.sources(), receiver.steps()).at(path);
                if (Set.of("isEmpty", "containsKey", "size").contains(name)) return Value.unknown();
            }
            if (owner.equals("java.lang.String") && name.equals("charAt") && receiver.data() instanceof String text
                    && args.size() == 1 && args.get(0).value().data() instanceof Integer i && 0 <= i && i < text.length()) {
                return combine(text.charAt(i), receiver, args.get(0).value(), path);
            }
            if (owner.equals("java.net.URLDecoder") && name.equals("decode") && !args.isEmpty()) {
                var encoded = args.get(0).value();
                if (encoded.data() == Input.TEXT) return encoded.at(path);
                if (fixedText(encoded) && args.stream().skip(1).allMatch(arg -> fixedText(arg.value()))) {
                    return new Value(FIXED_TEXT, encoded.sources(), encoded.steps()).at(path);
                }
            }
            if (owner.equals("java.util.List") && name.equals("of") && args.size() <= MAX_ELEMENTS
                    && args.stream().allMatch(arg -> type(arg.expression(), "java.lang.String"))) {
                var allocation = new Allocation(path.getLeaf(), null);
                state.lists.put(allocation, args);
                return Value.of(allocation, path);
            }
            if (Set.of("java.util.List", "java.util.ArrayList", "java.util.Map", "java.util.HashMap").contains(owner)) {
                var collectionResult = collectionCall(path, method, name, receiver, args, state);
                if (collectionResult != null) return collectionResult;
            }
            var result = callSource(method, receiver, args, depth);
            if (result != null) {
                state.invalidate(receiver);
                args.forEach(arg -> state.invalidate(arg.value()));
                return result.at(path);
            }
        }
        state.invalidate(receiver);
        args.forEach(arg -> state.invalidate(arg.value()));
        return Value.unknown();
    }

    private Value callSource(ExecutableElement method, Value receiver, List<Operand> arguments, int depth) {
        var declaration = trees.getPath(method);
        if (declaration == null || !availableSources.contains(declaration.getCompilationUnit().getSourceFile().toUri())
                || !(declaration.getLeaf() instanceof MethodTree tree) || tree.getBody() == null
                || tree.getParameters().size() != arguments.size()) return null;
        var modifiers = method.getModifiers();
        var owner = (TypeElement) method.getEnclosingElement();
        boolean exact = modifiers.contains(Modifier.STATIC) || modifiers.contains(Modifier.PRIVATE)
            || modifiers.contains(Modifier.FINAL) || owner.getModifiers().contains(Modifier.FINAL);
        if (!exact && !(receiver.data() instanceof Allocation instance && owner.equals(instance.type()))) return null;
        consultedMethods.putIfAbsent(tree, declaration);
        var locals = new State();
        for (int i = 0; i < tree.getParameters().size(); i++) {
            var parameter = child(declaration, tree.getParameters().get(i));
            var argument = arguments.get(i).value();
            locals.assign(trees.getElement(parameter), argument.data() instanceof Allocation ? Value.unknown() : argument);
        }
        var results = new ArrayList<Value>();
        var remaining = block(child(declaration, tree.getBody()), List.of(locals), null, results, depth - 1);
        if (!remaining.isEmpty() || results.isEmpty()) return Value.unknown();
        var summary = results.get(0);
        for (int i = 1; i < results.size(); i++) {
            var result = results.get(i);
            if (!summary.known() || !result.known()) return Value.unknown();
            if (Objects.equals(summary.data(), result.data())) {
                summary = combine(summary.data(), summary, result, declaration);
            } else if (fixedText(summary) && fixedText(result)) {
                summary = combine(FIXED_TEXT, summary, result, declaration);
            } else {
                return Value.unknown();
            }
        }
        return summary;
    }

    List<Alternative> arguments(TreePath call, TreePath scope, List<? extends ExpressionTree> arguments,
                                boolean runtime, boolean string, boolean varargs) {
        consultedMethods.clear();
        var alternatives = new ArrayList<Alternative>();
        for (var state : before(scope, call)) {
            if (call.getLeaf() instanceof MethodInvocationTree invocation
                    && invocation.getMethodSelect() instanceof MemberSelectTree member) {
                value(child(child(call, member), member.getExpression()), state, MAX_DEPTH);
            }
            // The invocation sees the vectors after evaluation of every argument.
            var values = operands(call, arguments, state, MAX_DEPTH);
            var groups = new ArrayList<List<Operand>>();
            var command = values.get(0);
            if (string) {
                groups.add(List.of(command));
            } else if (varargs && type(command.expression(), "java.lang.String")) {
                groups.add(values);
            } else {
                groups.add(vector(command, state));
            }
            if (runtime && values.size() > 1) groups.add(vector(values.get(1), state));
            if (runtime && values.size() > 2) groups.add(List.of(values.get(2)));
            alternatives.add(new Alternative(List.copyOf(state.conditions), groups));
        }
        return alternatives;
    }

    private List<Operand> vector(Operand operand, State state) {
        return operand.value().data() instanceof Allocation array
            ? state.lists.getOrDefault(array, List.of()) : List.of();
    }

    boolean fixedText(Value value) { return value.data() instanceof String || value.data() == FIXED_TEXT; }
    boolean inputText(Value value) { return value.data() == Input.TEXT; }
}

import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.util.*;
import javax.lang.model.element.*;
import javax.lang.model.type.TypeKind;

/** Bounded, side-effect-free interpretation of Java source for review evidence. */
final class CommandLocalFlow {
    private static final int MAX_STATES = 12;
    private static final int MAX_DEPTH = 24;
    private static final int MAX_ELEMENTS = 16;
    private static final Object UNKNOWN = new Object();
    private static final Object FIXED_TEXT = new Object();
    private enum Input { ARRAY, PARAMETER_VALUES, MAP, NAMES, HEADERS, COOKIES, COOKIE }
    private enum ByteStage { TEXT, BASE64, UNKNOWN }
    private record Bytes(boolean fromInput, String textPrefix, String environmentPrefix, ByteStage stage) {}
    private record TokenizedText(String delimiters) {}
    private record QueryField(Tree read, String key) {}
    private enum OffsetKind { NAME, VALUE, SEPARATOR }
    private record QueryOffset(QueryField field, OffsetKind kind) {
        QueryOffset at(OffsetKind next) { return new QueryOffset(field, next); }
    }
    private record InputText(String prefix, boolean nullable, String environmentPrefix, QueryField query) {
        InputText(String prefix, boolean nullable) { this(prefix, nullable, null); }
        InputText(String prefix, boolean nullable, String environmentPrefix) { this(prefix, nullable, environmentPrefix, null); }
        InputText nonNull() { return new InputText(prefix, false, environmentPrefix, query); }
    }
    private enum RuntimeValue { THIS, CLASS, LOADER, DIRECTORY_TEXT, DIRECTORY_FILE }
    private enum ResourceStage { URL, URI, PATH, FILE, EXECUTABLE }
    private record ResourceValue(ResourceStage stage, Set<String> files) {
        ResourceValue advance(ResourceStage next) { return new ResourceValue(next, files); }
    }
    private record ReturnAlternatives(List<Value> values) {}

    record Value(Object data, Set<TreePath> sources, Set<TreePath> steps,
                 Set<PathFactoryDispatch.Location> externalSteps) {
        Value(Object data, Set<TreePath> sources, Set<TreePath> steps) {
            this(data, sources, steps, Set.of());
        }

        static Value unknown() { return new Value(UNKNOWN, Set.of(), Set.of()); }

        static Value of(Object data, TreePath at) {
            return new Value(data, Set.of(), Set.of(at));
        }

        boolean known() { return data != UNKNOWN; }

        Value at(TreePath at) {
            return withSteps(Set.of(at));
        }

        Value withSteps(Set<TreePath> evidence) {
            if (data instanceof ReturnAlternatives alternatives) {
                return withData(new ReturnAlternatives(alternatives.values().stream()
                    .map(value -> value.withSteps(evidence)).toList()));
            }
            return known() ? new Value(data, sources, union(steps, evidence), externalSteps) : this;
        }

        Value withData(Object replacement) {
            return new Value(replacement, sources, steps, externalSteps);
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
        final List<Set<TreePath>> guards = new ArrayList<>();
        final Set<QueryOffset> locatedQueryOffsets = new HashSet<>();
        boolean constrainedEnvironment;

        State copy() {
            var copy = new State();
            copy.variables.putAll(variables);
            copy.lists.putAll(lists);
            copy.maps.putAll(maps);
            copy.conditions.addAll(conditions);
            copy.guards.addAll(guards);
            copy.locatedQueryOffsets.addAll(locatedQueryOffsets);
            copy.constrainedEnvironment = constrainedEnvironment;
            return copy;
        }

        void retainUnchanged(State possible) {
            variables.entrySet().removeIf(entry -> !Objects.equals(entry.getValue(), possible.variables.get(entry.getKey())));
            lists.entrySet().removeIf(entry -> !Objects.equals(entry.getValue(), possible.lists.get(entry.getKey())));
            maps.entrySet().removeIf(entry -> !Objects.equals(entry.getValue(), possible.maps.get(entry.getKey())));
            locatedQueryOffsets.retainAll(possible.locatedQueryOffsets);
        }

        void forget() {
            variables.clear();
            lists.clear();
            maps.clear();
            locatedQueryOffsets.clear();
        }

        void invalidate(Value value) {
            if (value.data() == Input.COOKIES || value.data() == Input.COOKIE) {
                variables.values().removeIf(stored -> stored.data() == Input.COOKIES || stored.data() == Input.COOKIE);
            }
            if (value.data() == Input.ARRAY || value.data() == Input.PARAMETER_VALUES
                    || value.data() == Input.MAP || value.data() instanceof Bytes || value.data() instanceof TokenizedText) {
                variables.values().removeIf(stored -> stored.data() == value.data());
            }
            if (value.data() instanceof Allocation allocation) {
                lists.remove(allocation);
                maps.remove(allocation);
            }
        }

        Value assign(Element element, Value value) {
            for (var guard : guards) value = value.withSteps(guard);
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
    private final PathFactoryDispatch factory;
    private final Set<String> pinnedResources;
    private final boolean directoryReadOnlyInSnapshot;
    private final List<TreePath> callerSites;
    private final Map<Tree, TreePath> consultedMethods = new LinkedHashMap<>();

    CommandLocalFlow(Trees trees, Set<java.net.URI> availableSources, PathFactoryDispatch factory,
                     Set<String> pinnedResources, boolean directoryReadOnlyInSnapshot, List<TreePath> callerSites) {
        this.trees = trees;
        this.positions = trees.getSourcePositions();
        this.availableSources = availableSources;
        this.factory = factory;
        this.pinnedResources = pinnedResources;
        this.directoryReadOnlyInSnapshot = directoryReadOnlyInSnapshot;
        this.callerSites = callerSites;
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
                         union(union(left.steps(), right.steps()), Set.of(at)),
                         union(left.externalSteps(), right.externalSteps()));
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
        return before(scope, call, List.of(new State()));
    }

    private List<State> before(TreePath scope, TreePath call, List<State> initial) {
        if (scope.getLeaf() instanceof MethodTree method && method.getBody() != null) {
            return block(child(scope, method.getBody()), initial, call, null, MAX_DEPTH);
        }
        if (scope.getLeaf() instanceof LambdaExpressionTree lambda && lambda.getBody() instanceof BlockTree body) {
            return block(child(scope, body), List.of(new State()), call, null, MAX_DEPTH);
        }
        return List.of(new State());
    }

    private boolean exactCaller(TreePath site, MethodInvocationTree invocation, ExecutableElement target) {
        var modifiers = target.getModifiers();
        if (modifiers.contains(Modifier.STATIC) || modifiers.contains(Modifier.PRIVATE) || modifiers.contains(Modifier.FINAL)
                || target.getEnclosingElement().getModifiers().contains(Modifier.FINAL)) return true;
        if (!(invocation.getMethodSelect() instanceof MemberSelectTree member)) return false;
        var receiver = unwrap(child(child(site, member), member.getExpression()));
        return target.getEnclosingElement().equals(factory.constructed(receiver));
    }

    private List<State> fromCallers(TreePath scope, TreePath sink) {
        if (!(scope.getLeaf() instanceof MethodTree method) || !(trees.getElement(scope) instanceof ExecutableElement target)
                || target.isVarArgs()) return List.of();
        var allowed = callerSites.stream().filter(site -> target.equals(trees.getElement(site))).toList();
        var result = new ArrayList<State>();
        for (var call : allowed) {
            var invocation = (MethodInvocationTree) call.getLeaf();
            if (invocation.getArguments().size() != method.getParameters().size() || !exactCaller(call, invocation, target)) continue;
            var caller = call.getParentPath();
            while (caller != null && !(caller.getLeaf() instanceof MethodTree || caller.getLeaf() instanceof LambdaExpressionTree)) {
                caller = caller.getParentPath();
            }
            if (caller == null || !(caller.getLeaf() instanceof MethodTree)) continue;
            for (var reached : before(caller, call)) {
                var input = new State();
                for (int i = 0; i < method.getParameters().size(); i++) {
                    var parameter = child(scope, method.getParameters().get(i));
                    if (!type(parameter, "java.lang.String")) continue;
                    var argument = value(child(call, invocation.getArguments().get(i)), reached, MAX_DEPTH);
                    if (inputText(argument)) {
                        input.assign(trees.getElement(parameter), constrainEnvironment(argument, reached).at(call).at(parameter));
                    }
                }
                if (!input.variables.isEmpty()) {
                    consultedMethods.putIfAbsent(caller.getLeaf(), caller);
                    result.addAll(before(scope, sink, List.of(input)));
                }
            }
        }
        return result.size() <= MAX_STATES ? result : List.of();
    }

    private List<State> block(TreePath block, List<State> states, TreePath stop, List<Value> returns, int depth) {
        if (depth <= 0) {
            if (returns != null) returns.add(Value.unknown());
            return List.of(new State());
        }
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
            if (!(value.data() instanceof Boolean)) {
                copy.conditions.add(new Condition(condition, taken));
                copy.constrainedEnvironment |= checksInputText(condition, state);
            }
            boolean nullRefined = refineNullCheck(condition, copy, taken);
            refineQueryOffset(condition, copy, taken);
            copy.guards.add(value.data() instanceof Boolean ? value.steps() : nullRefined ? Set.of(condition) : Set.of());
            result.add(copy);
        }
        return result;
    }

    private TreePath unwrap(TreePath path) {
        while (path.getLeaf() instanceof ParenthesizedTree grouping) path = child(path, grouping.getExpression());
        return path;
    }

    private boolean checksInputText(TreePath condition, State state) {
        return Boolean.TRUE.equals(new TreePathScanner<Boolean, Void>() {
            @Override public Boolean visitBinary(BinaryTree binary, Void ignored) {
                if (binary.getKind() == Tree.Kind.EQUAL_TO || binary.getKind() == Tree.Kind.NOT_EQUAL_TO) {
                    var leftPath = unwrap(child(getCurrentPath(), binary.getLeftOperand()));
                    var rightPath = unwrap(child(getCurrentPath(), binary.getRightOperand()));
                    var left = leftPath.getLeaf();
                    var right = rightPath.getLeaf();
                    if ((left.getKind() == Tree.Kind.NULL_LITERAL && right instanceof IdentifierTree)
                            || (right.getKind() == Tree.Kind.NULL_LITERAL && left instanceof IdentifierTree)) return false;
                    if (queryAvailabilityTest(leftPath, rightPath, state) != null) return false;
                }
                return super.visitBinary(binary, ignored);
            }
            @Override public Boolean visitIdentifier(IdentifierTree identifier, Void ignored) {
                var value = state.variables.get(trees.getElement(getCurrentPath()));
                return value != null && (value.data() instanceof InputText || value.data() instanceof Bytes
                    || value.data() instanceof QueryOffset || value.data() == Input.ARRAY || value.data() == Input.PARAMETER_VALUES);
            }
            @Override public Boolean visitMemberSelect(MemberSelectTree member, Void ignored) {
                var array = trees.getTypeMirror(child(getCurrentPath(), member.getExpression()));
                if (member.getIdentifier().contentEquals("length") && array != null && array.getKind() == TypeKind.ARRAY
                        && unwrap(child(getCurrentPath(), member.getExpression())).getLeaf() instanceof IdentifierTree) {
                    return false; // Array size constrains availability, not the text of a present element.
                }
                return super.visitMemberSelect(member, ignored);
            }
            @Override public Boolean visitMethodInvocation(MethodInvocationTree invocation, Void ignored) {
                if (trees.getElement(getCurrentPath()) instanceof ExecutableElement method
                        && Set.of("getParameter", "getParameterValues").contains(method.getSimpleName().toString())
                        && CommandEvidenceProbe.isHttpRead(method.getEnclosingElement().toString(),
                                                          method.getSimpleName().toString())) return true;
                return super.visitMethodInvocation(invocation, ignored);
            }
            @Override public Boolean reduce(Boolean first, Boolean second) {
                return Boolean.TRUE.equals(first) || Boolean.TRUE.equals(second);
            }
        }.scan(condition, null));
    }

    private Value constrainEnvironment(Value value, State state) {
        if (state.constrainedEnvironment && value.data() instanceof InputText text && text.environmentPrefix() != null) {
            return value.withData(new InputText(text.prefix(), text.nullable()));
        }
        return value;
    }

    private boolean minusOne(Tree tree) {
        if (tree instanceof LiteralTree literal) return Integer.valueOf(-1).equals(literal.getValue());
        return tree instanceof UnaryTree unary && tree.getKind() == Tree.Kind.UNARY_MINUS
            && unary.getExpression() instanceof LiteralTree literal && Integer.valueOf(1).equals(literal.getValue());
    }

    private void refineQueryOffset(TreePath condition, State state, boolean taken) {
        var path = unwrap(condition);
        var kind = path.getLeaf().getKind();
        if (!(path.getLeaf() instanceof BinaryTree check)
                || !((kind == Tree.Kind.NOT_EQUAL_TO && taken) || (kind == Tree.Kind.EQUAL_TO && !taken))) return;
        var left = unwrap(child(path, check.getLeftOperand()));
        var right = unwrap(child(path, check.getRightOperand()));
        var position = queryAvailabilityTest(left, right, state);
        if (position != null) state.locatedQueryOffsets.add(position);
    }

    private QueryOffset queryAvailabilityTest(TreePath left, TreePath right, State state) {
        var variable = minusOne(left.getLeaf()) ? right : minusOne(right.getLeaf()) ? left : null;
        if (variable == null || !(variable.getLeaf() instanceof IdentifierTree)) return null;
        var offset = state.variables.get(trees.getElement(variable));
        if (offset != null && offset.data() instanceof QueryOffset position && position.kind() != OffsetKind.VALUE) {
            return position;
        }
        return null;
    }

    private boolean refineNullCheck(TreePath condition, State state, boolean taken) {
        var path = unwrap(condition);
        if (!(path.getLeaf() instanceof BinaryTree check)
                || (check.getKind() != Tree.Kind.EQUAL_TO && check.getKind() != Tree.Kind.NOT_EQUAL_TO)) return false;
        var left = unwrap(child(path, check.getLeftOperand()));
        var right = unwrap(child(path, check.getRightOperand()));
        var variable = left.getLeaf().getKind() == Tree.Kind.NULL_LITERAL ? right
            : right.getLeaf().getKind() == Tree.Kind.NULL_LITERAL ? left : null;
        if (variable == null || !(variable.getLeaf() instanceof IdentifierTree)) return false;
        var symbol = trees.getElement(variable);
        var current = state.variables.get(symbol);
        if (current == null || !(current.data() instanceof InputText text) || !text.nullable()) return false;
        boolean isNull = taken == (check.getKind() == Tree.Kind.EQUAL_TO);
        state.variables.put(symbol, isNull ? Value.of(null, condition)
                            : current.withData(text.nonNull()).at(condition));
        return true;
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
            for (var state : alternatives) {
                if (!state.guards.isEmpty()) state.guards.remove(state.guards.size() - 1);
            }
            return alternatives.size() <= MAX_STATES ? alternatives : List.of(new State());
        }
        if (tree instanceof SwitchTree choice) {
            var alternatives = new ArrayList<State>();
            for (var state : states) alternatives.addAll(switchCase(path, choice, state, returns, depth));
            return alternatives.size() <= MAX_STATES ? alternatives : List.of(new State());
        }
        if (tree instanceof WhileLoopTree loop) {
            var selected = firstMatchingToken(path, loop, states, depth);
            if (selected != null) return selected;
            if (!hasLoopJump(loop.getStatement())) {
                return boundedLoop(path, loop.getCondition(), loop.getStatement(), List.of(), states, returns, depth - 1);
            }
        }
        if (tree instanceof ForLoopTree loop && !hasLoopJump(loop.getStatement())) {
            for (var initializer : loop.getInitializer()) {
                states = step(child(path, initializer), states, returns, depth - 1);
            }
            return boundedLoop(path, loop.getCondition(), loop.getStatement(), loop.getUpdate(), states, returns, depth - 1);
        }
        if (tree instanceof EnhancedForLoopTree loop) {
            var selected = firstMatchingCookie(path, loop, states, depth);
            if (selected != null) return selected;
        }
        if (returns != null && tree instanceof TryTree attempt && attempt.getResources().isEmpty()
                && attempt.getFinallyBlock() == null && attempt.getBlock().getStatements().size() == 1
                && attempt.getBlock().getStatements().get(0) instanceof ReturnTree) {
            // Resolve the normal return and account for every catch before considering subsequent returns.
            var remaining = new ArrayList<State>();
            for (var handler : attempt.getCatches()) {
                var catchPath = child(path, handler);
                var exceptional = states.stream().map(state -> {
                    var copy = state.copy();
                    copy.forget();
                    return copy;
                }).toList();
                remaining.addAll(block(child(catchPath, handler.getBlock()), exceptional, null, returns, depth - 1));
            }
            block(child(path, attempt.getBlock()), states, null, returns, depth - 1);
            return remaining.size() <= MAX_STATES ? remaining : List.of(new State());
        }
        if (tree instanceof ReturnTree exit) {
            if (returns != null && exit.getExpression() != null) {
                for (var state : states) {
                    var returned = constrainEnvironment(value(child(path, exit.getExpression()), state, depth), state).at(path);
                    for (var guard : state.guards) returned = returned.withSteps(guard);
                    returns.add(returned);
                }
            }
            return List.of();
        }
        if (tree instanceof ThrowTree) return List.of();
        if (tree instanceof VariableTree variable) {
            return assignLocals(states, trees.getElement(path), variable.getInitializer(), path, depth);
        }
        if (tree instanceof ExpressionStatementTree statement
                && statement.getExpression() instanceof AssignmentTree assignment
                && assignment.getVariable() instanceof IdentifierTree) {
            var expression = child(path, assignment);
            var target = trees.getElement(child(expression, assignment.getVariable()));
            if (target != null && (target.getKind() == ElementKind.LOCAL_VARIABLE || target.getKind() == ElementKind.PARAMETER)) {
                return assignLocals(states, target, assignment.getExpression(), expression, depth);
            }
        }
        for (var state : states) {
            if (tree instanceof ExpressionStatementTree expression) {
                value(child(path, expression.getExpression()), state, depth);
            } else if (!(tree instanceof EmptyStatementTree)) {
                state.forget();
                if (returns != null) returns.add(Value.unknown());
            }
        }
        return states;
    }

    private List<State> assignLocals(List<State> states, Element target, ExpressionTree expression,
                                    TreePath path, int depth) {
        var resulting = new ArrayList<State>();
        for (var state : states) {
            var assigned = expression == null ? Value.unknown() : value(child(path, expression), state, depth).at(path);
            if (assigned.data() instanceof ReturnAlternatives alternatives) {
                for (var option : alternatives.values()) {
                    var copy = state.copy();
                    copy.assign(target, option);
                    resulting.add(copy);
                }
            } else {
                state.assign(target, assigned);
                resulting.add(state);
            }
        }
        return resulting.size() <= MAX_STATES ? resulting : List.of(new State());
    }

    private boolean hasLoopJump(StatementTree body) {
        return Boolean.TRUE.equals(new TreeScanner<Boolean, Void>() {
            @Override public Boolean visitBreak(BreakTree node, Void ignored) { return true; }
            @Override public Boolean visitContinue(ContinueTree node, Void ignored) { return true; }
            @Override public Boolean reduce(Boolean left, Boolean right) {
                return Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right);
            }
        }.scan(body, null));
    }

    private TreePath callReceiver(TreePath path, String owner, String name, int arity) {
        path = unwrap(path);
        if (path.getLeaf() instanceof MethodInvocationTree call && call.getArguments().size() == arity
                && call.getMethodSelect() instanceof MemberSelectTree member
                && trees.getElement(path) instanceof ExecutableElement method
                && method.getEnclosingElement().toString().equals(owner) && method.getSimpleName().contentEquals(name)) {
            return unwrap(child(child(path, member), member.getExpression()));
        }
        return null;
    }

    /** Follow a typed tokenizer loop that selects the suffix of the first matching token. */
    private List<State> firstMatchingToken(TreePath path, WhileLoopTree loop, List<State> states, int depth) {
        if (!(loop.getStatement() instanceof BlockTree body) || body.getStatements().size() != 2
                || !(body.getStatements().get(0) instanceof VariableTree token) || token.getInitializer() == null
                || !(body.getStatements().get(1) instanceof IfTree guard) || guard.getElseStatement() != null
                || !(guard.getThenStatement() instanceof BlockTree matched) || matched.getStatements().size() != 2
                || !(matched.getStatements().get(1) instanceof BreakTree stop) || stop.getLabel() != null
                || !(matched.getStatements().get(0) instanceof ExpressionStatementTree update)
                || !(update.getExpression() instanceof AssignmentTree assignment)
                || !(assignment.getVariable() instanceof IdentifierTree)) return null;
        var bodyPath = child(path, body);
        var tokenPath = child(bodyPath, token);
        var hasToken = callReceiver(child(path, loop.getCondition()), "java.util.StringTokenizer", "hasMoreTokens", 0);
        var nextToken = callReceiver(child(tokenPath, token.getInitializer()), "java.util.StringTokenizer", "nextToken", 0);
        if (hasToken == null || nextToken == null || !(hasToken.getLeaf() instanceof IdentifierTree)
                || !(nextToken.getLeaf() instanceof IdentifierTree)) return null;
        var tokenizer = trees.getElement(hasToken);
        if (tokenizer == null || !tokenizer.equals(trees.getElement(nextToken))) return null;

        var guardPath = child(bodyPath, guard);
        var condition = unwrap(child(guardPath, guard.getCondition()));
        var updatePath = child(child(child(guardPath, matched), update), assignment);
        var suffix = unwrap(child(updatePath, assignment.getExpression()));
        var tested = callReceiver(condition, "java.lang.String", "startsWith", 1);
        var sliced = callReceiver(suffix, "java.lang.String", "substring", 1);
        var tokenSymbol = trees.getElement(tokenPath);
        if (tested == null || sliced == null || tokenSymbol == null || !tokenSymbol.equals(trees.getElement(tested))
                || !tokenSymbol.equals(trees.getElement(sliced))) return null;
        var prefix = ((MethodInvocationTree) condition.getLeaf()).getArguments().get(0);
        var offset = ((MethodInvocationTree) suffix.getLeaf()).getArguments().get(0);
        if (!(prefix instanceof LiteralTree start) || !(start.getValue() instanceof String key) || key.isEmpty()
                || !(offset instanceof LiteralTree index) || !Integer.valueOf(key.length()).equals(index.getValue())) return null;
        var target = trees.getElement(child(updatePath, assignment.getVariable()));
        if (target == null || (target.getKind() != ElementKind.LOCAL_VARIABLE && target.getKind() != ElementKind.PARAMETER)) {
            return null;
        }

        var exits = new ArrayList<State>();
        for (var state : states) {
            var input = value(hasToken, state, depth - 1);
            if (!(input.data() instanceof TokenizedText tokens)) {
                state.forget();
                exits.add(state);
                continue;
            }
            state.invalidate(input);
            var noMatch = state.copy();
            noMatch.conditions.add(new Condition(condition, false));
            exits.add(noMatch);
            if (key.chars().noneMatch(c -> tokens.delimiters().indexOf(c) >= 0)) {
                state.conditions.add(new Condition(condition, true));
                state.assign(target, input.withData(new InputText("", false)).at(path).at(tokenPath)
                    .at(condition).at(updatePath));
                exits.add(state);
            }
        }
        return exits.size() <= MAX_STATES ? exits : List.of(new State());
    }

    /** Summarize a cookie-name lookup whose first match assigns a local and exits the loop. */
    private List<State> firstMatchingCookie(TreePath path, EnhancedForLoopTree loop, List<State> states, int depth) {
        var branch = child(path, loop.getStatement());
        if (branch.getLeaf() instanceof BlockTree block && block.getStatements().size() == 1) {
            branch = child(branch, block.getStatements().get(0));
        }
        var variable = trees.getElement(child(path, loop.getVariable()));
        if (variable == null || !CommandEvidenceProbe.isCookie(variable.asType().toString())
                || !(branch.getLeaf() instanceof IfTree guard) || guard.getElseStatement() != null
                || !(guard.getThenStatement() instanceof BlockTree matched) || matched.getStatements().size() != 2
                || !(matched.getStatements().get(1) instanceof BreakTree stop) || stop.getLabel() != null
                || !(matched.getStatements().get(0) instanceof ExpressionStatementTree update)
                || !(update.getExpression() instanceof AssignmentTree assignment)
                || !(assignment.getVariable() instanceof IdentifierTree)
                || !matchesCookieName(child(branch, guard.getCondition()), variable)) return null;
        var updatePath = child(child(branch, matched), update);
        var target = trees.getElement(child(child(updatePath, assignment), assignment.getVariable()));
        if (target == null || (target.getKind() != ElementKind.LOCAL_VARIABLE && target.getKind() != ElementKind.PARAMETER)) {
            return null;
        }

        var exits = new ArrayList<State>();
        for (var current : states) {
            var cookies = value(child(path, loop.getExpression()), current, depth - 1);
            if (cookies.data() != Input.COOKIES) {
                current.forget();
                exits.add(current);
                continue;
            }
            var condition = child(branch, guard.getCondition());
            var noMatch = current.copy();
            noMatch.conditions.add(new Condition(condition, false));
            noMatch.assign(target, noMatch.variables.getOrDefault(target, Value.unknown()).at(condition));
            exits.add(noMatch);

            current.variables.put(variable, cookies.withData(Input.COOKIE).at(path));
            current.conditions.add(new Condition(condition, true));
            for (var found : step(updatePath, List.of(current), null, depth - 1)) {
                found.assign(target, found.variables.getOrDefault(target, Value.unknown()).at(condition));
                found.variables.remove(variable);
                exits.add(found);
            }
        }
        return exits.size() <= MAX_STATES ? exits : List.of(new State());
    }

    private boolean matchesCookieName(TreePath path, Element variable) {
        path = unwrap(path);
        if (!(path.getLeaf() instanceof MethodInvocationTree call) || call.getArguments().size() != 1
                || !(call.getMethodSelect() instanceof MemberSelectTree select)
                || !(trees.getElement(path) instanceof ExecutableElement method)
                || !method.getEnclosingElement().toString().equals("java.lang.String")
                || !method.getSimpleName().contentEquals("equals")) return false;
        var receiver = unwrap(child(child(path, select), select.getExpression()));
        var argument = unwrap(child(path, call.getArguments().get(0)));
        if (receiver.getLeaf() instanceof LiteralTree literal && literal.getValue() instanceof String) {
            return readsCookieName(argument, variable);
        }
        return argument.getLeaf() instanceof LiteralTree literal && literal.getValue() instanceof String
            && readsCookieName(receiver, variable);
    }

    private boolean readsCookieName(TreePath path, Element variable) {
        return path.getLeaf() instanceof MethodInvocationTree call && call.getArguments().isEmpty()
            && call.getMethodSelect() instanceof MemberSelectTree select
            && trees.getElement(path) instanceof ExecutableElement method
            && CommandEvidenceProbe.isCookie(method.getEnclosingElement().toString())
            && method.getSimpleName().contentEquals("getName")
            && variable.equals(trees.getElement(unwrap(child(child(path, select), select.getExpression()))));
    }

    /** Retain paths that exit at the first two checks; widen the remaining iterations to unknown. */
    private List<State> boundedLoop(TreePath loop, ExpressionTree condition, StatementTree body,
                                   List<? extends ExpressionStatementTree> updates, List<State> states,
                                   List<Value> returns, int depth) {
        if (depth <= 0) {
            if (returns != null) returns.add(Value.unknown());
            return List.of(new State());
        }
        var exits = new ArrayList<State>();
        var enters = new ArrayList<State>();
        for (var state : states) {
            Object guard = loopCondition(loop, condition, state, depth);
            if (!Boolean.TRUE.equals(guard)) exits.add(state.copy());
            if (!Boolean.FALSE.equals(guard)) enters.add(state);
        }
        boolean canRepeat = false;
        for (var state : step(child(loop, body), enters, returns, depth)) {
            for (var update : updates) value(child(child(loop, update), update.getExpression()), state, depth);
            Object guard = loopCondition(loop, condition, state, depth);
            if (Boolean.FALSE.equals(guard)) exits.add(state);
            else canRepeat = true;
        }
        if (canRepeat) {
            exits.add(new State());
            if (returns != null) returns.add(Value.unknown());
        }
        return exits.size() <= MAX_STATES ? exits : List.of(new State());
    }

    private Object loopCondition(TreePath loop, ExpressionTree condition, State state, int depth) {
        if (condition == null) return Boolean.TRUE;
        var path = child(loop, condition);
        var result = value(path, state, depth).data();
        if (!(result instanceof Boolean)) state.constrainedEnvironment |= checksInputText(path, state);
        return result;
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
                    if (label instanceof LiteralTree literal && switchMatches(selector.data(), literal.getValue())) {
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

    private boolean switchMatches(Object selector, Object label) {
        var number = integer(selector);
        return number == null ? Objects.equals(selector, label) : number.equals(integer(label));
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
        if (tree instanceof TypeCastTree cast) {
            var operand = value(child(path, cast.getExpression()), state, depth - 1);
            var type = trees.getTypeMirror(path);
            if (type == null || !type.getKind().isPrimitive()) return operand.at(path);
            if (type.getKind() == TypeKind.BOOLEAN && operand.data() instanceof Boolean) {
                return operand.at(path);
            }
            var n = integer(operand.data());
            if (n == null) return Value.unknown();
            Object converted = switch (type.getKind()) {
                case BYTE -> n.byteValue();
                case SHORT -> n.shortValue();
                case CHAR -> (char) n.intValue();
                case INT -> n.intValue();
                case LONG -> n.longValue();
                default -> UNKNOWN;
            };
            return converted == UNKNOWN ? Value.unknown() : combine(converted, operand, operand, path);
        }
        if (tree instanceof LiteralTree literal) return Value.of(literal.getValue(), path);
        if (tree instanceof IdentifierTree identifier) {
            if (identifier.getName().contentEquals("this")) return Value.of(RuntimeValue.THIS, path);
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
            var elementType = trees.getTypeMirror(path);
            if (array.data() == Input.COOKIES && index.data() instanceof Integer i && i >= 0
                    && elementType != null && CommandEvidenceProbe.isCookie(elementType.toString())) {
                return array.withData(Input.COOKIE).at(path);
            }
            if ((array.data() == Input.ARRAY || array.data() == Input.PARAMETER_VALUES) && type(path, "java.lang.String")) {
                return array.withData(new InputText("", array.data() != Input.PARAMETER_VALUES, "")).at(path);
            }
            return listRead(array, index, state, path);
        }
        if (tree instanceof MethodInvocationTree call) return invocation(path, call, state, depth - 1);
        if (tree instanceof ConditionalExpressionTree conditional) {
            var condition = value(child(path, conditional.getCondition()), state, depth - 1);
            if (condition.data() instanceof Boolean taken) {
                var chosen = taken ? conditional.getTrueExpression() : conditional.getFalseExpression();
                return value(child(path, chosen), state, depth - 1).withSteps(condition.steps()).at(path);
            }
            forgetOnEffects(child(path, conditional.getTrueExpression()), state, depth - 1);
            forgetOnEffects(child(path, conditional.getFalseExpression()), state, depth - 1);
            return Value.unknown();
        }
        if (tree instanceof BinaryTree binary && binary.getKind() == Tree.Kind.PLUS && type(path, "java.lang.String")) {
            var left = value(child(path, binary.getLeftOperand()), state, depth - 1);
            var right = value(child(path, binary.getRightOperand()), state, depth - 1);
            if (left.data() instanceof String l && right.data() instanceof String r) return combine(l + r, left, right, path);
            if (fixedText(left) && fixedText(right)) return combine(FIXED_TEXT, left, right, path);
            if (left.data() instanceof InputText text) {
                String suffix = "".equals(right.data()) ? text.environmentPrefix() : null;
                return combine(new InputText(text.prefix(), false, suffix), left, right, path);
            }
            if (right.data() instanceof InputText text) {
                String prefix = left.data() instanceof String literal && text.prefix() != null ? literal + text.prefix() : null;
                String environmentPrefix = left.data() instanceof String literal && text.environmentPrefix() != null
                    ? literal + text.environmentPrefix() : null;
                return combine(new InputText(prefix, false, environmentPrefix), left, right, path);
            }
            return Value.unknown();
        }
        if (tree instanceof BinaryTree comparison
                && (tree.getKind() == Tree.Kind.EQUAL_TO || tree.getKind() == Tree.Kind.NOT_EQUAL_TO)
                && (comparison.getLeftOperand().getKind() == Tree.Kind.NULL_LITERAL
                    || comparison.getRightOperand().getKind() == Tree.Kind.NULL_LITERAL)) {
            var left = value(child(path, comparison.getLeftOperand()), state, depth - 1);
            var right = value(child(path, comparison.getRightOperand()), state, depth - 1);
            if (left.known() && right.known() && knownNullability(left) && knownNullability(right)) {
                boolean equal = left.data() == null && right.data() == null;
                return combine(equal == (tree.getKind() == Tree.Kind.EQUAL_TO), left, right, path);
            }
            return Value.unknown();
        }
        if (tree instanceof BinaryTree binary) return binary(path, binary, state, depth - 1);
        if (tree instanceof UnaryTree unary) return unary(path, unary, state, depth - 1);
        if (tree instanceof MemberSelectTree member) {
            if (member.getIdentifier().contentEquals("class")
                    && trees.getElement(child(path, member.getExpression())) instanceof TypeElement type) {
                var definition = trees.getPath(type);
                if (definition != null && availableSources.contains(definition.getCompilationUnit().getSourceFile().toUri())) {
                    return Value.of(RuntimeValue.CLASS, path);
                }
            }
            forgetOnEffects(path, state, depth - 1);
            return Value.unknown();
        }
        state.forget();
        return Value.unknown();
    }

    private boolean knownNullability(Value value) {
        if (value.data() instanceof ReturnAlternatives) return false;
        if (value.data() instanceof ResourceValue resource) {
            return resource.stage() != ResourceStage.URL && resource.stage() != ResourceStage.FILE;
        }
        return value.data() instanceof InputText text ? !text.nullable() : !(value.data() instanceof Input);
    }

    private Long integer(Object value) {
        if (value instanceof Character letter) return (long) letter;
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
            return ((Number) value).longValue();
        }
        return null;
    }

    private boolean integral(TreePath path) {
        var type = trees.getTypeMirror(path);
        if (type == null) return false;
        return switch (type.getKind()) {
            case BYTE, SHORT, CHAR, INT, LONG -> true;
            default -> false;
        };
    }

    private Object integralResult(TreePath path, long value) {
        if (type(path, "long")) return value;
        return (int) value;
    }

    private Value binary(TreePath path, BinaryTree expression, State state, int depth) {
        var leftPath = child(path, expression.getLeftOperand());
        var rightPath = child(path, expression.getRightOperand());
        var left = value(leftPath, state, depth);
        var kind = expression.getKind();
        if (kind == Tree.Kind.CONDITIONAL_AND || kind == Tree.Kind.CONDITIONAL_OR) {
            boolean shortCircuit = kind == Tree.Kind.CONDITIONAL_OR;
            if (left.data() instanceof Boolean known) {
                if (known == shortCircuit) return left.at(path);
                return value(rightPath, state, depth).withSteps(left.steps()).at(path);
            }
            var possible = state.copy();
            var right = value(rightPath, possible, depth);
            state.retainUnchanged(possible);
            if (right.data() instanceof Boolean known && known == shortCircuit) return right.at(path);
            return Value.unknown();
        }
        var right = value(rightPath, state, depth);
        if (kind == Tree.Kind.PLUS) {
            var position = queryValueOffset(left, right, state);
            if (position == null) position = queryValueOffset(right, left, state);
            if (position != null) return combine(position, left, right, path);
        }
        var a = integer(left.data());
        var b = integer(right.data());
        if (a == null || b == null || !integral(leftPath) || !integral(rightPath)) return Value.unknown();
        long l = a, r = b;
        Object result = switch (kind) {
            case PLUS -> integralResult(path, l + r);
            case MINUS -> integralResult(path, l - r);
            case MULTIPLY -> integralResult(path, l * r);
            case DIVIDE -> r == 0 ? UNKNOWN : integralResult(path, l / r);
            case REMAINDER -> r == 0 ? UNKNOWN : integralResult(path, l % r);
            case LESS_THAN -> l < r;
            case LESS_THAN_EQUAL -> l <= r;
            case GREATER_THAN -> l > r;
            case GREATER_THAN_EQUAL -> l >= r;
            case EQUAL_TO -> l == r;
            case NOT_EQUAL_TO -> l != r;
            default -> UNKNOWN;
        };
        return result == UNKNOWN ? Value.unknown() : combine(result, left, right, path);
    }

    private QueryOffset queryValueOffset(Value index, Value length, State state) {
        if (index.data() instanceof QueryOffset offset && offset.kind() == OffsetKind.NAME
                && Integer.valueOf(offset.field().key().length()).equals(length.data())
                && state.locatedQueryOffsets.contains(offset)) return offset.at(OffsetKind.VALUE);
        return null;
    }

    private Value unary(TreePath path, UnaryTree expression, State state, int depth) {
        var operandPath = child(path, expression.getExpression());
        var operand = value(operandPath, state, depth);
        if (expression.getKind() == Tree.Kind.LOGICAL_COMPLEMENT && operand.data() instanceof Boolean known) {
            return combine(!known, operand, operand, path);
        }
        var n = integer(operand.data());
        if (n != null && integral(operandPath)) {
            if (expression.getKind() == Tree.Kind.UNARY_PLUS) return operand.at(path);
            if (expression.getKind() == Tree.Kind.UNARY_MINUS) {
                return combine(integralResult(path, -n), operand, operand, path);
            }
        }
        switch (expression.getKind()) {
            case PREFIX_INCREMENT, PREFIX_DECREMENT, POSTFIX_INCREMENT, POSTFIX_DECREMENT -> {
                if (operandPath.getLeaf() instanceof IdentifierTree) {
                    state.assign(trees.getElement(operandPath), Value.unknown());
                } else {
                    state.forget();
                }
            }
            default -> { }
        }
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
        if (type.getQualifiedName().contentEquals("java.util.StringTokenizer") && args.size() == 2
                && args.get(0).value().data() instanceof InputText text && text.query() != null && text.query().key() == null
                && args.get(1).value().data() instanceof String delimiters
                && !delimiters.isEmpty()) {
            return args.get(0).value().withData(new TokenizedText(delimiters)).at(path);
        }
        if (type.getQualifiedName().contentEquals("java.lang.String") && args.size() == 1 && byteArrayUnary(constructor)
                && args.get(0).value().data() instanceof Bytes bytes) {
            boolean restored = bytes.stage() == ByteStage.TEXT;
            var text = new InputText(restored ? bytes.textPrefix() : null, false, restored ? bytes.environmentPrefix() : null);
            return args.get(0).value().withData(bytes.fromInput() ? text : FIXED_TEXT).at(path);
        }
        if (type.getQualifiedName().contentEquals("java.io.File") && args.size() == 1
                && constructor.getParameters().get(0).asType().toString().equals("java.lang.String")) {
            var filename = args.get(0).value();
            if (filename.data() == RuntimeValue.DIRECTORY_TEXT) return filename.withData(RuntimeValue.DIRECTORY_FILE).at(path);
            if (filename.data() instanceof ResourceValue resource && resource.stage() == ResourceStage.PATH) {
                return filename.withData(resource.advance(ResourceStage.FILE)).at(path);
            }
        }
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
        var receiverPath = member instanceof MemberSelectTree select
            ? child(child(path, member), select.getExpression()) : null;
        var target = trees.getElement(path);
        if (target instanceof ExecutableElement method && receiverPath != null && call.getArguments().isEmpty()
                && method.getEnclosingElement().toString().equals("java.lang.StringBuilder")
                && method.getSimpleName().contentEquals("toString")
                && receiverPath.getLeaf() instanceof NewClassTree allocation && allocation.getArguments().size() == 1
                && trees.getElement(receiverPath) instanceof ExecutableElement constructor
                && constructor.getParameters().get(0).asType().toString().equals("java.lang.String")) {
            var operand = value(child(receiverPath, allocation.getArguments().get(0)), state, depth - 1);
            if (operand.data() instanceof InputText text) {
                return operand.withData(text.nonNull()).at(receiverPath).at(path);
            }
            if (fixedText(operand)) return operand.at(receiverPath).at(path);
            return Value.unknown();
        }
        var receiver = receiverPath == null ? Value.unknown() : value(receiverPath, state, depth);
        var args = operands(path, call.getArguments(), state, depth);
        if (target instanceof ExecutableElement method) {
            String owner = method.getEnclosingElement().toString();
            String name = method.getSimpleName().toString();
            var runtime = runtimeValue(path, owner, name, receiver, args);
            if (runtime != null) return runtime;
            if (CommandEvidenceProbe.isHttpRead(owner, name)) {
                Object input = switch (name) {
                    case "getParameterMap" -> Input.MAP;
                    case "getParameterValues" -> Input.PARAMETER_VALUES;
                    case "getParameterNames" -> Input.NAMES;
                    case "getHeaders" -> Input.HEADERS;
                    case "getCookies" -> Input.COOKIES;
                    case "getQueryString" -> new InputText("", true, null, new QueryField(call, null));
                    default -> type(path, "java.lang.String")
                        ? new InputText("", true, name.equals("getParameter") ? "" : null) : null;
                };
                if (input != null) return new Value(input, Set.of(path), Set.of(path));
            }
            if (receiver.data() == Input.COOKIE && CommandEvidenceProbe.isCookie(owner)
                    && name.equals("getValue") && args.isEmpty() && type(path, "java.lang.String")) {
                return receiver.withData(new InputText("", true)).at(path);
            }
            if (owner.equals("java.util.Map") && receiver.data() == Input.MAP) {
                if (name.equals("get")) return receiver.withData(Input.ARRAY).at(path);
                if (Set.of("isEmpty", "containsKey", "size").contains(name)) return Value.unknown();
            }
            if (owner.equals("java.util.Enumeration") && (receiver.data() == Input.NAMES || receiver.data() == Input.HEADERS)
                    && name.equals("nextElement") && type(path, "java.lang.String")) {
                boolean header = receiver.data() == Input.HEADERS;
                return receiver.withData(new InputText("", header, header ? "" : null)).at(path);
            }
            if (owner.equals("java.lang.String") && name.equals("charAt") && receiver.data() instanceof String text
                    && args.size() == 1 && args.get(0).value().data() instanceof Integer i && 0 <= i && i < text.length()) {
                return combine(text.charAt(i), receiver, args.get(0).value(), path);
            }
            if (owner.equals("java.lang.String")) {
                if (name.equals("length") && args.isEmpty() && receiver.data() instanceof String text) {
                    return receiver.withData(text.length()).at(path);
                }
                var query = queryOperation(path, name, receiver, args, state);
                if (query != null) return query;
            }
            if (owner.equals("java.net.URLDecoder") && name.equals("decode") && !args.isEmpty()) {
                var encoded = args.get(0).value();
                if (encoded.data() instanceof InputText text
                        && ("".equals(text.environmentPrefix()) || (text.query() != null && text.query().key() != null))
                        && args.size() == 2 && args.get(1).value().data() instanceof String charset
                        && "UTF-8".equalsIgnoreCase(charset)
                        && method.getParameters().get(1).asType().toString().equals("java.lang.String")) {
                    return encoded.withData(new InputText("", false, "")).at(path);
                }
                if (inputText(encoded)) return transformedText(encoded, path);
                if (fixedText(encoded) && args.stream().skip(1).allMatch(arg -> fixedText(arg.value()))) {
                    return encoded.withData(FIXED_TEXT).at(path);
                }
            }
            if (owner.equals("java.lang.String") && name.equals("substring") && inputText(receiver)
                    && (args.size() == 1 || args.size() == 2)
                    && method.getParameters().stream().allMatch(p -> p.asType().getKind() == TypeKind.INT)) {
                return transformedText(receiver, path);
            }
            if (owner.equals("java.lang.String") && name.equals("getBytes") && args.isEmpty() && type(path, "byte[]")) {
                if (receiver.data() instanceof InputText text) {
                    String prefix = text.prefix();
                    String asciiPrefix = prefix != null && prefix.chars().allMatch(c -> c < 128) ? prefix : null;
                    return receiver.withData(new Bytes(true, asciiPrefix, text.environmentPrefix(), ByteStage.TEXT)).at(path);
                }
                if (fixedText(receiver)) return receiver.withData(new Bytes(false, null, null, ByteStage.TEXT)).at(path);
            }
            if (owner.equals("org.apache.commons.codec.binary.Base64") && method.getModifiers().contains(Modifier.STATIC)
                    && Set.of("encodeBase64", "decodeBase64").contains(name) && args.size() == 1 && byteArrayUnary(method)
                    && type(path, "byte[]") && args.get(0).value().data() instanceof Bytes bytes) {
                ByteStage stage = name.equals("encodeBase64") && bytes.stage() == ByteStage.TEXT ? ByteStage.BASE64
                    : name.equals("decodeBase64") && bytes.stage() == ByteStage.BASE64 ? ByteStage.TEXT : ByteStage.UNKNOWN;
                return args.get(0).value().withData(new Bytes(bytes.fromInput(), bytes.textPrefix(),
                                                            bytes.environmentPrefix(), stage)).at(path);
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
            var result = callSource(path, method, receiver, args, depth);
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

    private Value queryOperation(TreePath path, String name, Value receiver, List<Operand> args, State state) {
        if (!(receiver.data() instanceof InputText text) || text.query() == null || text.query().key() != null
                || args.isEmpty()) return null;
        var first = args.get(0).value();
        if (name.equals("indexOf") && first.data() instanceof String word) {
            if (args.size() == 1 && word.matches("[A-Za-z0-9_.-]+=")) {
                return combine(new QueryOffset(new QueryField(text.query().read(), word), OffsetKind.NAME),
                               receiver, first, path);
            }
            if (args.size() == 2 && word.equals("&") && args.get(1).value().data() instanceof QueryOffset prior
                    && prior.field().read() == text.query().read() && prior.kind() == OffsetKind.NAME
                    && state.locatedQueryOffsets.contains(prior)) {
                return combine(prior.at(OffsetKind.SEPARATOR), receiver, args.get(1).value(), path);
            }
        }
        if (!name.equals("substring") || !(first.data() instanceof QueryOffset start)
                || start.field().read() != text.query().read() || start.kind() != OffsetKind.VALUE) return null;
        var encoded = new InputText("", false, null, start.field());
        if (args.size() == 1) return combine(encoded, receiver, first, path);
        if (args.size() == 2 && args.get(1).value().data() instanceof QueryOffset end
                && end.equals(start.at(OffsetKind.SEPARATOR)) && state.locatedQueryOffsets.contains(end)) {
            return combine(encoded, combine(encoded, receiver, first, path), args.get(1).value(), path);
        }
        return null;
    }

    private Value runtimeValue(TreePath path, String owner, String name, Value receiver, List<Operand> args) {
        Object data = receiver.data();
        if (args.isEmpty()) {
            if (owner.equals("java.lang.Object") && name.equals("getClass") && data == RuntimeValue.THIS) {
                return receiver.withData(RuntimeValue.CLASS).at(path);
            }
            if (owner.equals("java.lang.Class") && name.equals("getClassLoader") && data == RuntimeValue.CLASS) {
                return receiver.withData(RuntimeValue.LOADER).at(path);
            }
            if (!(data instanceof ResourceValue resource)) return null;
            ResourceStage next = switch (owner + "." + name) {
                case "java.net.URL.toURI" -> resource.stage() == ResourceStage.URL ? ResourceStage.URI : null;
                case "java.net.URI.getPath" -> resource.stage() == ResourceStage.URI ? ResourceStage.PATH : null;
                case "java.io.File.getAbsolutePath" -> resource.stage() == ResourceStage.FILE ? ResourceStage.EXECUTABLE : null;
                default -> null;
            };
            return next == null ? null : receiver.withData(resource.advance(next)).at(path);
        }
        if (args.size() != 1 || !(args.get(0).value().data() instanceof String key)) return null;
        if (owner.equals("java.lang.System") && name.equals("getProperty") && key.equals("user.dir")
                && directoryReadOnlyInSnapshot) return args.get(0).value().withData(RuntimeValue.DIRECTORY_TEXT).at(path);
        String resource = "src/main/resources/" + key;
        if (owner.equals("java.lang.ClassLoader") && name.equals("getResource") && data == RuntimeValue.LOADER
                && pinnedResources.contains(resource)) {
            return combine(new ResourceValue(ResourceStage.URL, Set.of(resource)), receiver, args.get(0).value(), path);
        }
        return null;
    }

    private boolean byteArrayUnary(ExecutableElement method) {
        return method.getParameters().size() == 1 && method.getParameters().get(0).asType().toString().equals("byte[]");
    }

    private Value transformedText(Value input, TreePath path) {
        var text = (InputText) input.data();
        return input.withData(new InputText("".equals(text.prefix()) ? "" : null, false)).at(path);
    }

    private Value callSource(TreePath site, ExecutableElement method, Value receiver, List<Operand> arguments, int depth) {
        if (receiver.data() instanceof PathFactoryDispatch.Receiver selected) {
            var results = new ArrayList<Value>();
            for (var type : selected.types()) {
                var implementation = factory.methodOn(type, method);
                var returned = implementation == null ? null : evaluate(implementation, arguments, depth);
                if (returned == null || !returned.known()) return Value.unknown();
                results.add(returned);
            }
            var merged = mergeReturns(results, site);
            if (!merged.known()) return merged;
            return new Value(merged.data(), merged.sources(), union(merged.steps(), receiver.steps()),
                             union(merged.externalSteps(), receiver.externalSteps()));
        }
        var selected = factory.factory(method);
        if (selected != null) {
            var definition = trees.getPath(method);
            consultedMethods.putIfAbsent(definition.getLeaf(), definition);
            return new Value(selected, Set.of(), Set.of(site), selected.evidence());
        }
        var modifiers = method.getModifiers();
        var owner = (TypeElement) method.getEnclosingElement();
        boolean exact = modifiers.contains(Modifier.STATIC) || modifiers.contains(Modifier.PRIVATE)
            || modifiers.contains(Modifier.FINAL) || owner.getModifiers().contains(Modifier.FINAL);
        return exact || (receiver.data() instanceof Allocation instance && owner.equals(instance.type()))
            ? evaluate(method, arguments, depth) : null;
    }

    private Value evaluate(ExecutableElement method, List<Operand> arguments, int depth) {
        var declaration = trees.getPath(method);
        if (declaration == null || !availableSources.contains(declaration.getCompilationUnit().getSourceFile().toUri())
                || !(declaration.getLeaf() instanceof MethodTree tree) || tree.getBody() == null
                || tree.getParameters().size() != arguments.size()) return null;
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
        return mergeReturns(results, declaration);
    }

    private Value mergeReturns(List<Value> results, TreePath location) {
        // Preserve constant and input-derived return alternatives instead of proving either for the whole helper.
        var alternatives = results.stream().flatMap(value -> value.data() instanceof ReturnAlternatives split
            ? split.values().stream() : java.util.stream.Stream.of(value)).toList();
        if (alternatives.size() <= MAX_STATES && alternatives.stream().anyMatch(this::fixedText)
                && alternatives.stream().anyMatch(this::inputText)
                && alternatives.stream().allMatch(value -> fixedText(value) || inputText(value))) {
            return Value.of(new ReturnAlternatives(alternatives), location).at(location);
        }
        var summary = results.get(0);
        for (int i = 1; i < results.size(); i++) {
            var result = results.get(i);
            if (!summary.known() || !result.known()) return Value.unknown();
            if (Objects.equals(summary.data(), result.data())) {
                summary = combine(summary.data(), summary, result, location);
            } else if (fixedText(summary) && fixedText(result)) {
                summary = combine(FIXED_TEXT, summary, result, location);
            } else if (summary.data() instanceof InputText left && result.data() instanceof InputText right) {
                String prefix = Objects.equals(left.prefix(), right.prefix()) ? left.prefix() : null;
                String environmentPrefix = Objects.equals(left.environmentPrefix(), right.environmentPrefix())
                    ? left.environmentPrefix() : null;
                summary = combine(new InputText(prefix, left.nullable() || right.nullable(), environmentPrefix),
                                  summary, result, location);
            } else if (summary.data() instanceof ResourceValue left && result.data() instanceof ResourceValue right
                    && left.stage() == right.stage()) {
                summary = combine(new ResourceValue(left.stage(), union(left.files(), right.files())), summary, result, location);
            } else if (summary.data() instanceof ResourceValue resource && resource.stage() == ResourceStage.FILE
                    && result.data() == null) {
                summary = combine(resource, summary, result, location);
            } else if (result.data() instanceof ResourceValue resource && resource.stage() == ResourceStage.FILE
                    && summary.data() == null) {
                summary = combine(resource, summary, result, location);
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
        var reached = new ArrayList<>(before(scope, call));
        if (runtime && !callerSites.isEmpty()) reached.addAll(fromCallers(scope, call));
        for (var state : reached) {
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
            if (runtime && values.size() > 1) {
                groups.add(vector(values.get(1), state).stream()
                    .map(slot -> new Operand(slot.expression(), constrainEnvironment(slot.value(), state))).toList());
            }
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
    boolean inputText(Value value) { return value.data() instanceof InputText; }

    String inputPrefix(Value value) { return value.data() instanceof InputText text ? text.prefix() : null; }

    String environmentControl(Value value) {
        if (!(value.data() instanceof InputText text) || text.environmentPrefix() == null) return "";
        String prefix = text.environmentPrefix();
        if (prefix.isEmpty()) return "*";
        int separator = prefix.indexOf('=');
        return separator > 0 && prefix.substring(0, separator).matches("[A-Za-z_][A-Za-z0-9_]*")
            ? prefix.substring(0, separator) : "";
    }

    boolean processDirectory(Value value) { return value.data() == RuntimeValue.DIRECTORY_FILE; }

    Set<String> programResources(Value value) {
        return value.data() instanceof ResourceValue resource && resource.stage() == ResourceStage.EXECUTABLE
            ? resource.files() : Set.of();
    }
}

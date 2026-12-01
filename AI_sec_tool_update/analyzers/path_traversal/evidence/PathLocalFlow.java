import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.util.*;
import java.util.function.BiPredicate;
import java.util.function.ToLongFunction;
import java.util.stream.Collectors;
import javax.lang.model.element.*;
import javax.lang.model.type.TypeKind;

/** Tracks values reaching a typed filesystem operation, with optional bounded project evidence. */
final class PathLocalFlow {
    private static final Set<String> OPERATIONS = Set.of("file_read", "file_write", "file_io", "file_metadata");
    private static final Set<String> PATH_VALUES = Set.of("java.io.File", "java.nio.file.Path", "java.lang.String");
    private static final Set<String> DERIVATIONS = Set.of(
        "path_construction", "lexical_normalization", "canonicalization", "basename_extraction");
    private static final int MAX_EVIDENCE_LINES = 24;

    private static final int MAX_HELPER_DEPTH = 3;
    private static final int MAX_COLLECTION_ENTRIES = 16;
    private static final String STRING = "java.lang.String";
    private static final String PATH = "java.nio.file.Path";
    private static final String URI_COMPONENT = "external_uri_path_component";
    private static final String HASH_MAP = "java.util.HashMap";
    private static final String ARRAY_LIST = "java.util.ArrayList";
    private static final Set<String> API_FLOW_FACTS = Set.of(
        "http_header_enumeration", "header_availability_guard_true", "header_element_from_receiver",
        "url_decode_from_argument_1", "verified_http_read", "http_string_slice");
    private static final String HTTP_ARRAY_ELEMENT = "http_parameter_array_element";
    private static final Set<String> HTTP_PARAMETER_FACTS = Set.of(
        "http_parameter_map", "http_parameter_values", "http_parameter_map_lookup", HTTP_ARRAY_ELEMENT,
        "http_parameter_uri_path_argument", "http_parameter_path_construction");
    private static final Set<String> HELPER_DECISION_FACTS = Set.of(
        "if_true", "if_false", "conditional_true", "conditional_false", "switch_case_selected");
    private static final String FIXED_ALTERNATIVE = "fixed_alternative_";
    private static final Set<String> DISPATCH_FACTS = Set.of("factory_call", "factory_return_target",
        "factory_resource_target", "factory_reflective_class", "verified_dispatch_return", "dispatch_target_method");
    private static final Set<String> LIST_ALTERNATIVE_FACTS = Set.of(
        "list_append", "list_remove_index", "list_get_by_index", "local_definition", "local_assignment");

    private enum Origin {
        FIXED_VALUE, CONFIGURATION_VALUE, EXTERNAL_INPUT_IN_EXPRESSION, POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION,
        HTTP_HEADER_ENUMERATION, HTTP_HEADER_NAME_ENUMERATION, HTTP_PARAMETER_MAP, HTTP_PARAMETER_ARRAY,
        LOCAL_COLLECTION, LOCAL_OBJECT, UNKNOWN
    }
    enum CollectionOperation {
        MAP_GET("map_get_by_key"), MAP_PUT("map_put_for_key"), LIST_GET("list_get_by_index"),
        LIST_APPEND("list_append"), LIST_REMOVE_INDEX("list_remove_index");

        final String role;

        CollectionOperation(String role) { this.role = role; }
        boolean reads() { return this == MAP_GET || this == LIST_GET; }
    }
    private record LocalMap(Map<String, Value> entries) {}
    private record LocalList(List<Value> entries) {}
    private record ApiSignature(String owner, String name, List<String> parameters) {}
    private enum Propagation {
        HEADER_ELEMENT_FROM_RECEIVER, URL_DECODE_FROM_ARGUMENT_1, STRING_REPLACE_CHARS, STRING_SLICE
    }
    private static final Map<ApiSignature, Propagation> API_SUMMARIES = Map.of(
        new ApiSignature("java.util.Enumeration", "nextElement", List.of()), Propagation.HEADER_ELEMENT_FROM_RECEIVER,
        new ApiSignature("java.net.URLDecoder", "decode", List.of(STRING, STRING)), Propagation.URL_DECODE_FROM_ARGUMENT_1,
        new ApiSignature("java.net.URLDecoder", "decode", List.of(STRING, "java.nio.charset.Charset")),
            Propagation.URL_DECODE_FROM_ARGUMENT_1,
        new ApiSignature(STRING, "substring", List.of("int")), Propagation.STRING_SLICE,
        new ApiSignature(STRING, "substring", List.of("int", "int")), Propagation.STRING_SLICE,
        new ApiSignature(STRING, "replace", List.of("char", "char")), Propagation.STRING_REPLACE_CHARS);
    private record Fact(String file, long first, long last, String role, boolean inHelper) {}
    private record PathForm(Tree normalized, boolean real, List<Fact> check) {
        static PathForm join(PathForm first, PathForm second) {
            if (first == null || second == null || first.normalized != second.normalized || first.real != second.real) {
                return null;
            }
            return first.check.equals(second.check) ? first : new PathForm(first.normalized, first.real, List.of());
        }
    }
    private record HeaderGuard(Element receiver, Value binding, Fact check) {}
    private record Controls(Set<Long> lines, Set<Fact> facts, Set<HeaderGuard> headerGuards) {}
    private static final Controls ENTRY = new Controls(Set.of(), Set.of(), Set.of());

    private record Value(Origin origin, Object literal, Set<Integer> sites, Set<Long> lines,
                         Set<Long> fixedDefinitions, Set<Fact> facts, PathForm pathForm) {
        Value(Origin origin, Object literal, Set<Integer> sites, Set<Long> lines, Set<Long> fixedDefinitions) {
            this(origin, literal, sites, lines, fixedDefinitions, Set.of());
        }

        Value(Origin origin, Object literal, Set<Integer> sites, Set<Long> lines, Set<Long> fixedDefinitions,
              Set<Fact> facts) {
            this(origin, literal, sites, lines, fixedDefinitions, facts, null);
        }

        Value withPathForm(PathForm form) {
            return new Value(origin, literal, sites, lines, fixedDefinitions, facts, form);
        }

        Value withFacts(Collection<Fact> extra) {
            return new Value(origin, literal, sites, lines, fixedDefinitions, union(facts, extra), pathForm);
        }

        Value under(Controls controls) {
            return withLines(controls.lines()).withFacts(controls.facts());
        }

        Value withLines(Collection<Long> extra) {
            return new Value(origin, literal, sites, union(lines, extra), fixedDefinitions, facts, pathForm);
        }

        Value definedAt(long line) {
            return new Value(origin, literal, sites, union(lines, Set.of(line)),
                origin == Origin.FIXED_VALUE ? union(fixedDefinitions, Set.of(line)) : fixedDefinitions, facts, pathForm);
        }

        Value derivedAt(int site, long line) {
            return new Value(origin, null, union(sites, Set.of(site)), union(lines, Set.of(line)), fixedDefinitions, facts);
        }
    }

    private static final Value UNKNOWN = new Value(Origin.UNKNOWN, null, Set.of(), Set.of(), Set.of());
    private final Trees trees;
    private final Map<Tree, PathEvidenceProbe.Site> sites;
    private final ToLongFunction<Tree> line;
    private final CompilationUnitTree unit;
    private final Map<CompilationUnitTree, String> files;
    private final PathFactoryDispatch dispatch;
    private final int depth;
    private final List<Value> returns;
    private boolean unsupported;
    private int budget = 1500;

    PathLocalFlow(Trees trees, Map<Tree, PathEvidenceProbe.Site> sites, ToLongFunction<Tree> line,
                  CompilationUnitTree unit, Map<CompilationUnitTree, String> files, PathFactoryDispatch dispatch) {
        this(trees, sites, line, unit, files, dispatch, 0, null);
    }

    private PathLocalFlow(Trees trees, Map<Tree, PathEvidenceProbe.Site> sites, ToLongFunction<Tree> line,
                          CompilationUnitTree unit, Map<CompilationUnitTree, String> files,
                          PathFactoryDispatch dispatch, int depth, List<Value> returns) {
        this.trees = trees;
        this.sites = sites;
        this.line = line;
        this.unit = unit;
        this.files = files;
        this.dispatch = dispatch;
        this.depth = depth;
        this.returns = returns;
    }

    private PathLocalFlow nested(TreePath path, List<Value> returned) {
        var childUnit = path.getCompilationUnit();
        return new PathLocalFlow(trees, Map.of(),
            tree -> lineAt(childUnit, trees.getSourcePositions().getStartPosition(childUnit, tree)),
            childUnit, files, dispatch, depth + 1, returned);
    }

    private static long lineAt(CompilationUnitTree unit, long position) {
        return position < 0 ? -1 : unit.getLineMap().getLineNumber(position);
    }

    private Fact fact(Tree tree, String role) {
        return new Fact(files.get(unit), line.applyAsLong(tree), line.applyAsLong(tree), role, returns != null);
    }

    private Controls selected(Controls controls, Value condition, Tree decision, String role, Tree skipped) {
        var lines = union(controls.lines(), condition.lines);
        if (files == null) return new Controls(lines, controls.facts(), controls.headerGuards());
        var facts = union(controls.facts(), condition.facts);
        facts.add(fact(decision, role));
        if (skipped != null) exclude(facts, skipped, line.applyAsLong(skipped) + 1, Long.MAX_VALUE);
        return new Controls(lines, facts, controls.headerGuards());
    }

    private void exclude(Set<Fact> facts, Tree tree, long first, long before) {
        long end = trees.getSourcePositions().getEndPosition(unit, tree);
        long last = Math.min(lineAt(unit, end - 1) - 1, before - 1);
        // Exclude shared boundary lines where Joern may also locate a reachable sibling.
        if (first <= last) facts.add(new Fact(files.get(unit), first, last,
            depth == 0 ? "excluded_branch" : "excluded_helper_branch", returns != null));
    }

    private Value explained(Value value, Tree tree, String role) {
        return files == null ? value : value.withFacts(Set.of(fact(tree, role)));
    }

    void analyze(TreePath path) {
        var method = (MethodTree) path.getLeaf();
        statement(child(path, method.getBody()), new HashMap<>(), ENTRY);
    }

    private static TreePath child(TreePath path, Tree tree) { return new TreePath(path, tree); }

    private static <T> Set<T> union(Set<T> first, Collection<T> second) {
        var result = new LinkedHashSet<>(first);
        result.addAll(second);
        return result;
    }

    private static <T> Set<T> intersection(Set<T> first, Set<T> second) {
        var result = new LinkedHashSet<>(first);
        result.retainAll(second);
        return result;
    }

    private static boolean local(Element element) {
        return element != null && switch (element.getKind()) {
            case LOCAL_VARIABLE, RESOURCE_VARIABLE, PARAMETER, EXCEPTION_PARAMETER -> true;
            default -> false;
        };
    }

    private Value literal(Tree tree, Object value) {
        return value instanceof String || value instanceof Integer || value instanceof Boolean || (files != null && value instanceof Character)
            ? new Value(Origin.FIXED_VALUE, value, Set.of(), Set.of(line.applyAsLong(tree)), Set.of()) : UNKNOWN;
    }

    private static Value combine(Value left, Value right) {
        Origin origin = Origin.UNKNOWN;
        if (left.origin == Origin.EXTERNAL_INPUT_IN_EXPRESSION || right.origin == Origin.EXTERNAL_INPUT_IN_EXPRESSION) {
            origin = Origin.EXTERNAL_INPUT_IN_EXPRESSION;
        } else if (externalScalar(left.origin) || externalScalar(right.origin)) {
            origin = Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION;
        } else if (modeledScalar(left.origin) && modeledScalar(right.origin)) {
            origin = left.origin == Origin.CONFIGURATION_VALUE || right.origin == Origin.CONFIGURATION_VALUE
                ? Origin.CONFIGURATION_VALUE : Origin.FIXED_VALUE;
        }
        return new Value(origin, null, union(left.sites, right.sites), union(left.lines, right.lines),
            union(left.fixedDefinitions, right.fixedDefinitions), union(left.facts, right.facts));
    }

    private static boolean externalScalar(Origin origin) {
        return origin == Origin.EXTERNAL_INPUT_IN_EXPRESSION || origin == Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION;
    }

    private static boolean modeledScalar(Origin origin) {
        return externalScalar(origin) || origin == Origin.FIXED_VALUE || origin == Origin.CONFIGURATION_VALUE;
    }

    private static boolean parameterValue(Value value) {
        return externalScalar(value.origin) && value.facts.stream().anyMatch(fact -> fact.role().equals(HTTP_ARRAY_ELEMENT));
    }

    private static boolean parameterRouteFact(Fact fact) {
        var role = fact.role();
        return HTTP_PARAMETER_FACTS.contains(role) || LIST_ALTERNATIVE_FACTS.contains(role)
            || role.startsWith("actual_argument_") || role.equals("verified_helper_call") || role.equals("helper_return");
    }

    private static boolean headerNameRouteFact(Fact fact) {
        return fact.role().equals("http_header_names") || fact.role().startsWith("header_name_");
    }

    private static Value join(Value first, Value second) {
        var origin = first.origin == second.origin ? first.origin : Origin.UNKNOWN;
        var commonValue = Objects.equals(first.literal, second.literal) ? first.literal : null;
        var sharedFacts = intersection(first.facts, second.facts);
        if (origin == Origin.FIXED_VALUE) {
            var branchFacts = union(first.facts, second.facts);
            if (branchFacts.stream().anyMatch(fact -> fact.role().equals("list_get_by_index")
                    || fact.role().equals(FIXED_ALTERNATIVE + "list_get_by_index"))) {
                // Both branches yield fixed values. Keep branch-only witnesses without making them unconditional.
                branchFacts.removeAll(sharedFacts);
                for (var fact : branchFacts) {
                    if (LIST_ALTERNATIVE_FACTS.contains(fact.role())) {
                        sharedFacts.add(new Fact(fact.file(), fact.first(), fact.last(),
                            FIXED_ALTERNATIVE + fact.role(), fact.inHelper()));
                    } else if (fact.role().startsWith(FIXED_ALTERNATIVE)) {
                        sharedFacts.add(fact);
                    }
                }
            }
        } else if (modeledScalar(first.origin) && modeledScalar(second.origin)
                && (externalScalar(first.origin) || externalScalar(second.origin))) {
            var apiFacts = union(first.facts, second.facts).stream()
                .filter(fact -> API_FLOW_FACTS.contains(fact.role())).toList();
            if (!apiFacts.isEmpty()) {
                // Only propagate the API evidence across alternatives. Branch exclusions still require agreement.
                if (first.origin != second.origin) origin = Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION;
                sharedFacts.addAll(apiFacts);
            }
            // Keep a witness from the input-dependent branch when the other branch yields a known fallback.
            var input = externalScalar(first.origin) ? first : second;
            var fallback = input == first ? second : first;
            if (parameterValue(input) && !externalScalar(fallback.origin)) {
                origin = Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION;
                input.facts.stream().filter(PathLocalFlow::parameterRouteFact).forEach(sharedFacts::add);
            }
            if (!externalScalar(fallback.origin) && input.facts.stream().anyMatch(
                    fact -> fact.role().equals("header_name_selected_assignment"))) {
                // Retain the input branch's carrier and collection access; exclusions are branch-local.
                origin = Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION;
                input.facts.stream().filter(fact -> headerNameRouteFact(fact)
                    || LIST_ALTERNATIVE_FACTS.contains(fact.role())
                    || HELPER_DECISION_FACTS.contains(fact.role())
                    || fact.role().startsWith("actual_argument_")
                    || Set.of("local_list_created", "helper_return", "verified_helper_call").contains(fact.role()))
                    .forEach(sharedFacts::add);
            }
        }
        return new Value(origin, commonValue, intersection(first.sites, second.sites), union(first.lines, second.lines),
            intersection(first.fixedDefinitions, second.fixedDefinitions), sharedFacts,
            PathForm.join(first.pathForm, second.pathForm));
    }

    private static void merge(Map<Element, Value> env, Map<Element, Value> left, Map<Element, Value> right) {
        env.clear();
        for (var symbol : union(left.keySet(), right.keySet())) {
            env.put(symbol, join(left.getOrDefault(symbol, UNKNOWN), right.getOrDefault(symbol, UNKNOWN)));
        }
    }

    private static String csv(Collection<? extends Number> values) {
        return values.stream().map(Number::longValue).filter(value -> value > 0).distinct().sorted()
            .limit(MAX_EVIDENCE_LINES).map(String::valueOf).collect(Collectors.joining(","));
    }

    private void use(PathEvidenceProbe.Site operation, int argument, Value value, Controls controls) {
        var producers = union(value.sites, Set.of(operation.id()));
        var references = union(value.lines, controls.lines());
        references.add(operation.line());
        System.out.printf("USE\t%d\t%d\t%s\t%s\t%s\t%s%n", operation.id(), argument,
            value.origin.name().toLowerCase(Locale.ROOT), csv(producers), csv(references), csv(value.fixedDefinitions));
        if (files != null) {
            var facts = union(value.facts, controls.facts());
            var boundary = value.pathForm == null ? List.<Fact>of() : value.pathForm.check();
            facts.addAll(boundary);
            boolean headerRoute = externalScalar(value.origin)
                && facts.stream().anyMatch(item -> item.role().equals("header_availability_guard_true"));
            var ordered = facts.stream();
            boolean parameterRoute = parameterValue(value);
            boolean headerNameRoute = facts.stream().anyMatch(item -> item.role().equals("header_name_selected_assignment"));
            if (parameterRoute || headerNameRoute || !boundary.isEmpty() || facts.stream().anyMatch(item ->
                    item.role().equals("verified_dispatch_return") || item.role().equals(URI_COMPONENT))) {
                ordered = ordered.sorted(Comparator.comparingInt(item -> {
                    var role = item.role();
                    if (role.startsWith("path_boundary_") || role.equals(URI_COMPONENT)
                            || (headerNameRoute && (headerNameRouteFact(item) || role.startsWith("list_")))) return -1;
                    return (parameterRoute && parameterRouteFact(item)) || DISPATCH_FACTS.contains(role)
                        || role.startsWith("actual_argument_") || role.equals("helper_return") ? 0 : 1;
                }));
            }
            for (var item : ordered.limit(MAX_EVIDENCE_LINES).toList()) {
                if (item.file() != null && item.first() > 0 && item.last() >= item.first()) {
                    String role = headerRoute && item.inHelper() && HELPER_DECISION_FACTS.contains(item.role())
                        ? "helper_" + item.role() : item.role();
                    System.out.printf("FACT\t%d\t%d\t%s\t%d\t%d\t%s%n", operation.id(), argument,
                        item.file(), item.first(), item.last(), role);
                }
            }
        }
    }

    private void recordOperation(PathEvidenceProbe.Site site, Value receiver, List<Value> args, Controls controls) {
        if (site.owner().equals("java.io.File") && !site.method().equals("<init>")) {
            use(site, 0, receiver, controls);
            return;
        }
        for (int index = 0; index < Math.min(args.size(), site.parameters().size()); index++) {
            var parameter = site.parameters().get(index);
            if (site.owner().equals("java.nio.file.Files") ? parameter.equals("java.nio.file.Path") : PATH_VALUES.contains(parameter)) {
                use(site, index + 1, args.get(index), controls);
            }
        }
    }

    private Value call(TreePath path, TreePath receiver, List<? extends ExpressionTree> arguments,
                       Map<Element, Value> env, Controls controls) {
        if (dispatch != null && receiver != null && arguments.isEmpty()
                && receiver.getLeaf() instanceof NewClassTree creation && creation.getClassBody() == null
                && creation.getArguments().size() == 1
                && trees.getElement(path) instanceof ExecutableElement method
                && method.getSimpleName().contentEquals("toString")
                && method.getEnclosingElement().toString().equals("java.lang.StringBuilder")
                && trees.getElement(receiver) instanceof ExecutableElement ctor
                && ctor.getParameters().get(0).asType().toString().equals(STRING)) {
            var value = expression(child(receiver, creation.getArguments().get(0)), env, controls);
            return modeledScalar(value.origin) ? atCall(value, path.getLeaf(), "string_builder_copy") : UNKNOWN;
        }
        var receiverValue = receiver == null ? UNKNOWN : expression(receiver, env, controls);
        var args = arguments.stream().map(arg -> expression(child(path, arg), env, controls)).toList();
        var site = sites.get(path.getLeaf());
        if (site == null) return files == null ? UNKNOWN : projectCall(path, receiver, receiverValue, args, controls);
        if (OPERATIONS.contains(site.role())) {
            recordOperation(site, receiverValue, args, controls);
        } else if (site.role().equals("external_input_api")) {
            return httpRead(path, site.method());
        } else if (DERIVATIONS.contains(site.role())) {
            int uriPath = site.owner().equals("java.net.URI") ? switch (site.parameters().size()) {
                case 4, 5 -> 2;
                case 7 -> 4;
                default -> -1;
            } : -1;
            var value = path.getLeaf() instanceof NewClassTree || site.owner().equals("java.nio.file.Paths")
                || (site.owner().equals("java.nio.file.Path") && site.method().equals("of"))
                ? new Value(Origin.FIXED_VALUE, null, Set.of(), Set.of(), Set.of()) : receiverValue;
            for (int i = 0; i < args.size(); i++) {
                // Null optional URI components are absent, rather than unmodeled values.
                if (uriPath >= 0 && i != uriPath && arguments.get(i).getKind() == Tree.Kind.NULL_LITERAL) continue;
                value = combine(value, args.get(i));
            }
            if (parameterValue(value) && site.role().equals("path_construction")) {
                if (site.owner().equals("java.net.URI")) {
                    if (uriPath < 0 || !parameterValue(args.get(uriPath))) return UNKNOWN;
                    value = explained(args.get(uriPath), arguments.get(uriPath), "http_parameter_uri_path_argument");
                }
                value = explained(value, path.getLeaf(), "http_parameter_path_construction");
            }
            if (uriPath >= 0 && externalScalar(args.get(uriPath).origin)) {
                value = explained(value, arguments.get(uriPath), URI_COMPONENT);
            }
            value = value.derivedAt(site.id(), site.line());
            if (files != null && site.owner().equals(PATH) && arguments.isEmpty() && modeledScalar(value.origin)
                    && (site.method().equals("normalize") || site.method().equals("toRealPath"))) {
                value = value.withPathForm(new PathForm(path.getLeaf(), site.method().equals("toRealPath"), List.of()));
            }
            return value;
        }
        return UNKNOWN;
    }

    private Value httpRead(TreePath path, String method) {
        var type = trees.getTypeMirror(path);
        var tree = path.getLeaf();
        if (type != null && type.toString().equals(STRING)) {
            return explained(new Value(Origin.EXTERNAL_INPUT_IN_EXPRESSION, null, Set.of(),
                Set.of(line.applyAsLong(tree)), Set.of()), tree, "verified_http_read");
        }
        if (files != null && type != null && trees.getElement(path) instanceof ExecutableElement target
                && target.getEnclosingElement().toString().endsWith("ServletRequest")) {
            if (method.equals("getHeaderNames") && target.getParameters().isEmpty()
                    && type.toString().equals("java.util.Enumeration<java.lang.String>")) {
                return requestContainer(tree, Origin.HTTP_HEADER_NAME_ENUMERATION, "http_header_names");
            }
            if (method.equals("getParameterMap") && target.getParameters().isEmpty()
                    && type.toString().equals("java.util.Map<java.lang.String,java.lang.String[]>")) {
                return requestContainer(tree, Origin.HTTP_PARAMETER_MAP, "http_parameter_map");
            }
            if (method.equals("getParameterValues") && target.getParameters().size() == 1
                    && target.getParameters().get(0).asType().toString().equals(STRING)
                    && type.toString().equals("java.lang.String[]")) {
                return requestContainer(tree, Origin.HTTP_PARAMETER_ARRAY, "http_parameter_values");
            }
        }
        if (files != null && method.equals("getHeaders") && type != null
                && type.toString().equals("java.util.Enumeration<java.lang.String>")
                && trees.getElement(path) instanceof ExecutableElement target
                && target.getParameters().size() == 1 && target.getParameters().get(0).asType().toString().equals(STRING)) {
            return explained(new Value(Origin.HTTP_HEADER_ENUMERATION, null, Set.of(),
                Set.of(line.applyAsLong(tree)), Set.of()), tree, "http_header_enumeration");
        }
        return UNKNOWN;
    }

    private Value requestContainer(Tree tree, Origin origin, String role) {
        return explained(new Value(origin, null, Set.of(), Set.of(line.applyAsLong(tree)), Set.of()), tree, role);
    }

    private Value propagated(Tree tree, Value input, Origin origin, String role) {
        return explained(new Value(origin, null, input.sites, union(input.lines, Set.of(line.applyAsLong(tree))),
            input.fixedDefinitions, input.facts), tree, role);
    }

    private Value headerElement(TreePath call, TreePath receiverPath, Value receiver, Controls controls) {
        if (receiver.origin != Origin.HTTP_HEADER_ENUMERATION) return UNKNOWN;
        var receiverSymbol = receiverPath == null ? null : trees.getElement(receiverPath);
        var guards = controls.headerGuards().stream()
            .filter(guard -> guard.receiver().equals(receiverSymbol) && guard.binding() == receiver)
            .map(HeaderGuard::check).toList();
        return propagated(call.getLeaf(), receiver, Origin.EXTERNAL_INPUT_IN_EXPRESSION, "header_element_from_receiver")
            .withFacts(guards);
    }

    private Value applySummary(TreePath path, Propagation summary, TreePath receiverPath, Value receiver,
                               List<Value> args, Controls controls) {
        var type = trees.getTypeMirror(path);
        if (type == null || !type.toString().equals(STRING)) return UNKNOWN;
        var call = path.getLeaf();
        return switch (summary) {
            case HEADER_ELEMENT_FROM_RECEIVER -> headerElement(path, receiverPath, receiver, controls);
            case URL_DECODE_FROM_ARGUMENT_1 -> args.size() == 2 && externalScalar(args.get(0).origin)
                ? propagated(call, args.get(0), args.get(0).origin, "url_decode_from_argument_1") : UNKNOWN;
            case STRING_REPLACE_CHARS -> replaceChars(call, receiver, args);
            case STRING_SLICE -> externalScalar(receiver.origin)
                && !(args.size() == 2 && args.get(0).literal instanceof Integer start
                    && args.get(1).literal instanceof Integer end && end <= start)
                ? propagated(call, receiver, Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION, "http_string_slice")
                : UNKNOWN;
        };
    }

    private Value replaceChars(Tree call, Value receiver, List<Value> args) {
        if (!modeledScalar(receiver.origin) || externalScalar(receiver.origin)
                || args.stream().anyMatch(value -> !(value.literal instanceof Character)
                    && value.origin != Origin.CONFIGURATION_VALUE)) {
            return UNKNOWN;
        }
        var value = combine(combine(receiver, args.get(0)), args.get(1));
        String literal = receiver.literal instanceof String text && args.get(0).literal instanceof Character from
            && args.get(1).literal instanceof Character to ? text.replace(from, to) : null;
        value = new Value(value.origin, literal, value.sites, value.lines, value.fixedDefinitions, value.facts);
        String role = args.stream().anyMatch(arg -> arg.origin == Origin.CONFIGURATION_VALUE)
            ? "string_platform_char_replacement" : "string_constant_char_replacement";
        return explained(value.withLines(Set.of(line.applyAsLong(call))), call, role);
    }

    private Value atCall(Value value, Tree call, String role) {
        return explained(new Value(value.origin, value.literal, Set.of(), Set.of(line.applyAsLong(call)),
            Set.of(), value.facts), call, role);
    }

    private boolean inSnapshot(TreePath definition) {
        return definition != null && files.containsKey(definition.getCompilationUnit());
    }

    private Value configuration(VariableElement variable, Tree reference) {
        if (!variable.getModifiers().containsAll(Set.of(Modifier.STATIC, Modifier.FINAL))) return UNKNOWN;
        if (variable.getEnclosingElement() instanceof TypeElement owner
                && owner.getQualifiedName().contentEquals("java.io.File")
                && Set.of("separator", "pathSeparator", "separatorChar", "pathSeparatorChar")
                    .contains(variable.getSimpleName().toString())) {
            return explained(new Value(Origin.CONFIGURATION_VALUE, null, Set.of(), Set.of(), Set.of()),
                reference, "platform_path_separator");
        }
        if (!variable.asType().toString().equals(STRING)) return UNKNOWN;
        var definition = trees.getPath(variable);
        if (depth >= MAX_HELPER_DEPTH || !inSnapshot(definition) || !(definition.getLeaf() instanceof VariableTree declaration)
                || declaration.getInitializer() == null) return UNKNOWN;
        var frame = nested(definition, null);
        var value = frame.read(child(definition, declaration.getInitializer()), new HashMap<>(), ENTRY);
        if (value.origin != Origin.FIXED_VALUE && value.origin != Origin.CONFIGURATION_VALUE) return UNKNOWN;
        return atCall(frame.explained(value, declaration, "static_final_initializer"), reference, "static_final_read");
    }

    private boolean exactReceiver(TreePath receiver, TypeElement owner) {
        if (receiver == null || !(receiver.getLeaf() instanceof NewClassTree created)
                || created.getClassBody() != null) return false;
        var type = trees.getTypeMirror(receiver);
        return type != null && type.toString().equals(owner.getQualifiedName().toString());
    }

    private CollectionOperation collectionOperation(TreePath path) {
        return collectionOperation(trees, path);
    }

    static CollectionOperation collectionOperation(Trees trees, TreePath path) {
        if (!(path.getLeaf() instanceof MethodInvocationTree call)
                || !(trees.getElement(path) instanceof ExecutableElement target)
                || !(target.getEnclosingElement() instanceof TypeElement owner)) return null;
        String kind = owner.getQualifiedName().toString();
        String name = target.getSimpleName().toString();
        int arity = call.getArguments().size();
        if (target.getParameters().size() != arity) return null;
        if (kind.equals(HASH_MAP) || kind.equals("java.util.Map")) {
            if (name.equals("get") && arity == 1) return CollectionOperation.MAP_GET;
            if (name.equals("put") && arity == 2) return CollectionOperation.MAP_PUT;
        }
        if ((kind.equals(ARRAY_LIST) || kind.equals("java.util.List")) && arity == 1) {
            if (name.equals("add")) return CollectionOperation.LIST_APPEND;
            if (target.getParameters().get(0).asType().getKind() == TypeKind.INT) {
                if (name.equals("get")) return CollectionOperation.LIST_GET;
                if (name.equals("remove")) return CollectionOperation.LIST_REMOVE_INDEX;
            }
        }
        return null;
    }

    private boolean supportedReceiverReference(TreePath reference, TreePath method,
                                               BiPredicate<TreePath, Boolean> supports) {
        var select = reference.getParentPath();
        if (!(select.getLeaf() instanceof MemberSelectTree member) || member.getExpression() != reference.getLeaf()) {
            return false;
        }
        var call = select.getParentPath();
        if (!(call.getLeaf() instanceof MethodInvocationTree invocation) || invocation.getMethodSelect() != member) {
            return false;
        }
        for (var ancestor = call.getParentPath(); ancestor != method; ancestor = ancestor.getParentPath()) {
            if (ancestor.getLeaf() instanceof LambdaExpressionTree || ancestor.getLeaf() instanceof ClassTree
                    || ancestor.getLeaf() instanceof MethodTree) return false;
        }
        boolean standalone = call.getParentPath().getLeaf() instanceof ExpressionStatementTree statement
            && statement.getExpression() == invocation;
        return supports.test(call, standalone);
    }

    private boolean onlyLocalReceiverUses(TreePath declaration, Element symbol, BiPredicate<TreePath, Boolean> supports) {
        return onlyLocalReferences(declaration, symbol,
            (reference, method) -> supportedReceiverReference(reference, method, supports));
    }

    private boolean onlyLocalReferences(TreePath declaration, Element symbol, BiPredicate<TreePath, TreePath> supports) {
        var method = declaration;
        while (method != null && !(method.getLeaf() instanceof MethodTree)) method = method.getParentPath();
        if (method == null) return false;
        var enclosing = method;
        // Admit exact receiver uses only. An alias, escape or unsupported mutator invalidates the model.
        var escapes = new TreePathScanner<Boolean, Void>() {
            @Override public Boolean visitIdentifier(IdentifierTree node, Void unused) {
                var reference = getCurrentPath();
                return symbol.equals(trees.getElement(reference)) && !supports.test(reference, enclosing);
            }
            @Override public Boolean reduce(Boolean first, Boolean second) {
                return Boolean.TRUE.equals(first) || Boolean.TRUE.equals(second);
            }
        }.scan(enclosing, null);
        return !Boolean.TRUE.equals(escapes);
    }

    private boolean readOnlyParameterUse(TreePath reference, TreePath method, Origin origin) {
        for (var ancestor = reference.getParentPath(); ancestor != method; ancestor = ancestor.getParentPath()) {
            if (ancestor.getLeaf() instanceof LambdaExpressionTree || ancestor.getLeaf() instanceof ClassTree) return false;
        }
        var parent = reference.getParentPath();
        while (parent.getLeaf() instanceof ParenthesizedTree) {
            reference = parent;
            parent = parent.getParentPath();
        }
        var tree = parent.getLeaf();
        var used = reference.getLeaf();
        if (tree instanceof AssignmentTree assignment) return assignment.getVariable() == used;
        if (tree instanceof BinaryTree comparison && (comparison.getKind() == Tree.Kind.EQUAL_TO
                || comparison.getKind() == Tree.Kind.NOT_EQUAL_TO)) {
            var other = comparison.getLeftOperand() == used ? comparison.getRightOperand() : comparison.getLeftOperand();
            return other.getKind() == Tree.Kind.NULL_LITERAL;
        }
        if (origin == Origin.HTTP_PARAMETER_MAP) {
            return supportedReceiverReference(reference, method, (call, standalone) -> {
                if (collectionOperation(call) == CollectionOperation.MAP_GET) return true;
                return trees.getElement(call) instanceof ExecutableElement target
                    && target.getEnclosingElement().toString().equals("java.util.Map")
                    && Set.of("isEmpty", "containsKey").contains(target.getSimpleName().toString());
            });
        }
        if (tree instanceof MemberSelectTree member) return member.getIdentifier().contentEquals("length");
        if (!(tree instanceof ArrayAccessTree access) || access.getExpression() != used) return false;
        var consumer = parent.getParentPath();
        while (consumer.getLeaf() instanceof ParenthesizedTree) {
            parent = consumer;
            consumer = consumer.getParentPath();
        }
        var next = consumer.getLeaf();
        var element = parent.getLeaf();
        return !(next instanceof AssignmentTree assignment && assignment.getVariable() == element)
            && !(next instanceof CompoundAssignmentTree compound && compound.getVariable() == element);
    }

    private Value localBinding(Element symbol, Value value) {
        if (value.origin != Origin.HTTP_PARAMETER_MAP && value.origin != Origin.HTTP_PARAMETER_ARRAY) return value;
        var declaration = trees.getPath(symbol);
        // A mutable array or escaped alias cannot retain external provenance under this local model.
        return declaration != null && onlyLocalReferences(declaration, symbol,
            (reference, method) -> readOnlyParameterUse(reference, method, value.origin)) ? value : UNKNOWN;
    }

    private Value newLocalCollection(TreePath declaration, Element symbol, ExpressionTree initializer) {
        if (files == null || symbol == null || symbol.getKind() != ElementKind.LOCAL_VARIABLE
                || !(initializer instanceof NewClassTree created) || created.getClassBody() != null
                || !created.getArguments().isEmpty()
                || !(trees.getElement(child(declaration, created)) instanceof ExecutableElement constructor)
                || !(constructor.getEnclosingElement() instanceof TypeElement owner)) {
            return UNKNOWN;
        }
        String kind = owner.getQualifiedName().toString();
        Object contents = switch (kind) {
            case HASH_MAP -> new LocalMap(Map.of());
            case ARRAY_LIST -> new LocalList(List.of());
            default -> null;
        };
        if (contents == null || !onlyLocalReceiverUses(declaration, symbol, (call, standalone) -> {
            var operation = collectionOperation(call);
            return operation != null && (operation.reads() || standalone);
        })) return UNKNOWN;
        var value = new Value(Origin.LOCAL_COLLECTION, contents, Set.of(), Set.of(), Set.of());
        return explained(value, initializer, kind.equals(HASH_MAP) ? "local_map_created" : "local_list_created");
    }

    private boolean updateCollection(TreePath path, Map<Element, Value> env, Controls controls) {
        if (files == null) return false;
        var operation = collectionOperation(path);
        if (operation == null || operation.reads()) return false;
        var call = (MethodInvocationTree) path.getLeaf();
        if (!(call.getMethodSelect() instanceof MemberSelectTree member)) return false;
        var receiver = trees.getElement(child(child(path, member), member.getExpression()));
        var tracked = env.getOrDefault(receiver, UNKNOWN);
        if (tracked.origin != Origin.LOCAL_COLLECTION || tracked.literal == null) return false;
        var firstPath = child(path, call.getArguments().get(0));
        var first = read(firstPath, env, controls);
        Value updated = UNKNOWN;
        if (operation == CollectionOperation.MAP_PUT && tracked.literal instanceof LocalMap map) {
            var valuePath = child(path, call.getArguments().get(1));
            var value = read(valuePath, env, controls);
            if (first.literal instanceof String key
                    && (map.entries().size() < MAX_COLLECTION_ENTRIES || map.entries().containsKey(key))) {
                var entries = new HashMap<>(map.entries());
                var stored = stringValue(valuePath, value).withLines(first.lines).withFacts(first.facts).under(controls);
                entries.put(key, explained(stored, call, operation.role));
                updated = collectionWith(tracked, new LocalMap(Map.copyOf(entries)));
            }
        } else if (tracked.literal instanceof LocalList list) {
            var entries = new ArrayList<>(list.entries());
            if (operation == CollectionOperation.LIST_APPEND && entries.size() < MAX_COLLECTION_ENTRIES) {
                entries.add(explained(stringValue(firstPath, first).under(controls), call, operation.role));
                updated = collectionWith(tracked, new LocalList(List.copyOf(entries)));
            } else if (operation == CollectionOperation.LIST_REMOVE_INDEX
                    && first.literal instanceof Integer index && index >= 0 && index < entries.size()) {
                entries.remove(index.intValue());
                updated = explained(collectionWith(tracked, new LocalList(List.copyOf(entries)))
                    .withLines(first.lines).withFacts(first.facts).under(controls), call, operation.role);
            }
        }
        env.put(receiver, env.get(receiver) == tracked ? updated : UNKNOWN);
        return true;
    }

    private Value stringValue(TreePath path, Value value) {
        var type = trees.getTypeMirror(path);
        return type != null && type.toString().equals(STRING) ? value : UNKNOWN;
    }

    private static Value collectionWith(Value collection, Object contents) {
        return new Value(Origin.LOCAL_COLLECTION, contents, collection.sites, collection.lines,
            collection.fixedDefinitions, collection.facts);
    }

    private Value readCollection(Tree call, CollectionOperation operation, Value collection, Value key) {
        Value value;
        if (operation == CollectionOperation.MAP_GET && collection.literal instanceof LocalMap map
                && key.literal instanceof String text && map.entries().containsKey(text)) {
            value = map.entries().get(text);
        } else if (operation == CollectionOperation.LIST_GET && collection.literal instanceof LocalList list
                && key.literal instanceof Integer index && index >= 0 && index < list.entries().size()) {
            value = list.entries().get(index);
        } else {
            return UNKNOWN;
        }
        return explained(value.withLines(union(collection.lines, key.lines))
            .withFacts(union(collection.facts, key.facts)), call, operation.role);
    }

    private String builderMethod(TreePath path) {
        if (!(trees.getElement(path) instanceof ExecutableElement target)) return "";
        var owner = target.getEnclosingElement().toString();
        if (owner.equals("java.lang.AbstractStringBuilder") && target.getSimpleName().contentEquals("length")
                && target.getParameters().isEmpty()) return "length[]";
        if (!owner.equals("java.lang.StringBuilder")) return "";
        return target.getSimpleName() + target.getParameters().stream()
            .map(parameter -> parameter.asType().toString()).toList().toString();
    }

    private boolean builderArgument(TreePath path, Element builder) {
        var tree = path.getLeaf();
        if (tree instanceof LiteralTree) return true;
        if (tree instanceof IdentifierTree) return local(trees.getElement(path));
        if (tree instanceof ParenthesizedTree p) return builderArgument(child(path, p.getExpression()), builder);
        if (tree instanceof BinaryTree b && b.getKind() == Tree.Kind.MINUS) {
            return builderArgument(child(path, b.getLeftOperand()), builder)
                && builderArgument(child(path, b.getRightOperand()), builder);
        }
        if (!(tree instanceof MethodInvocationTree call) || !call.getArguments().isEmpty()
                || !(call.getMethodSelect() instanceof MemberSelectTree select)
                || !(trees.getElement(path) instanceof ExecutableElement target)
                || !target.getSimpleName().contentEquals("length")) return false;
        var receiver = child(child(path, select), select.getExpression());
        return target.getEnclosingElement().toString().equals(STRING)
                ? builderArgument(receiver, builder) : builderMethod(path).equals("length[]")
                    && builder.equals(trees.getElement(receiver));
    }

    private boolean isolatedBuilderMutation(TreePath path) {
        if (dispatch == null || !(path.getLeaf() instanceof MethodInvocationTree invocation)
                || !(invocation.getMethodSelect() instanceof MemberSelectTree select)
                || !Set.of("append[java.lang.String]", "replace[int, int, java.lang.String]").contains(builderMethod(path))) {
            return false;
        }
        var receiver = child(child(path, select), select.getExpression());
        if (!(receiver.getLeaf() instanceof IdentifierTree)
                || !(trees.getElement(receiver) instanceof VariableElement builder)
                || builder.getKind() != ElementKind.LOCAL_VARIABLE) return false;
        var declaration = trees.getPath(builder);
        if (declaration == null || !(declaration.getLeaf() instanceof VariableTree variable)
                || variable.getInitializer() == null) return false;
        var type = dispatch.constructed(child(declaration, variable.getInitializer()));
        return type != null && type.getQualifiedName().contentEquals("java.lang.StringBuilder")
            && invocation.getArguments().stream().allMatch(arg -> builderArgument(child(path, arg), builder))
            && onlyLocalReceiverUses(declaration, builder, (call, standalone) -> switch (builderMethod(call)) {
                case "length[]", "toString[]" -> true;
                case "append[java.lang.String]", "replace[int, int, java.lang.String]" -> standalone;
                default -> false;
            });
    }

    private Value projectCall(TreePath path, TreePath receiver, Value base, List<Value> args, Controls controls) {
        if (!(trees.getElement(path) instanceof ExecutableElement target)
                || !(target.getEnclosingElement() instanceof TypeElement owner)) return UNKNOWN;
        var tree = path.getLeaf();
        String className = owner.getQualifiedName().toString();
        String name = target.getSimpleName().toString();
        if (tree instanceof NewClassTree) {
            return objectValue(dispatch.exactObject(path), tree, "known_receiver_creation");
        }
        var signature = new ApiSignature(className, name,
            target.getParameters().stream().map(parameter -> parameter.asType().toString()).toList());
        var summary = API_SUMMARIES.get(signature);
        if (summary != null) return applySummary(path, summary, receiver, base, args, controls);
        if (base.origin == Origin.HTTP_PARAMETER_MAP && collectionOperation(path) == CollectionOperation.MAP_GET
                && args.get(0).literal instanceof String && trees.getTypeMirror(path).toString().equals("java.lang.String[]")) {
            return propagated(tree, base, Origin.HTTP_PARAMETER_ARRAY, "http_parameter_map_lookup");
        }
        if (base.origin == Origin.LOCAL_COLLECTION) {
            var operation = collectionOperation(path);
            if (operation != null && operation.reads()) return readCollection(tree, operation, base, args.get(0));
        }
        if ("external_input_api".equals(PathEvidenceProbe.role(className, name))) return httpRead(path, name);
        if (className.equals("java.lang.String") && name.equals("charAt") && base.literal instanceof String text
                && args.size() == 1 && args.get(0).literal instanceof Integer index && index >= 0 && index < text.length()) {
            return explained(literal(tree, text.charAt(index)).withLines(union(base.lines, args.get(0).lines))
                .withFacts(union(base.facts, args.get(0).facts)), tree, "constant_string_index");
        }
        if (className.equals("java.lang.System") && name.equals("getProperty") && args.size() == 1
                && args.get(0).literal instanceof String key && key.equals("user.dir")) {
            return explained(new Value(Origin.CONFIGURATION_VALUE, null, Set.of(), Set.of(), Set.of()),
                tree, "jvm_working_directory");
        }
        if (!(tree instanceof MethodInvocationTree invocation)) return UNKNOWN;
        if (!target.getReturnType().toString().equals(STRING)) {
            return objectValue(dispatch.factory(target), tree, "factory_call");
        }
        boolean fixedTarget = target.getModifiers().stream().anyMatch(
            modifier -> modifier == Modifier.STATIC || modifier == Modifier.PRIVATE || modifier == Modifier.FINAL)
            || owner.getModifiers().contains(Modifier.FINAL) || exactReceiver(receiver, owner);
        if (fixedTarget) return analyzeHelper(target, invocation, args);
        if (base.literal instanceof PathFactoryDispatch.Receiver possible && depth < MAX_HELPER_DEPTH) {
            var result = analyzeDispatch(possible, target, invocation, args);
            if (result != UNKNOWN) return result.withFacts(base.facts);
        }
        return unresolvedHelper(owner, invocation, args);
    }

    private Value objectValue(PathFactoryDispatch.Receiver receiver, Tree tree, String role) {
        if (receiver == null) return UNKNOWN;
        var facts = new LinkedHashSet<Fact>();
        for (var location : receiver.evidence()) {
            facts.add(new Fact(location.file(), location.line(), location.line(), location.role(), true));
        }
        var value = new Value(Origin.LOCAL_OBJECT, receiver, Set.of(), Set.of(line.applyAsLong(tree)), Set.of(), facts);
        return explained(value, tree, role);
    }

    private Value analyzeDispatch(PathFactoryDispatch.Receiver receiver, ExecutableElement declaration,
                                  MethodInvocationTree invocation, List<Value> args) {
        Value merged = null;
        for (var type : receiver.types()) {
            var target = dispatch.methodOn(type, declaration);
            if (target == null) return UNKNOWN;
            var value = analyzeHelper(target, invocation, args);
            if (!modeledScalar(value.origin)) return UNKNOWN;
            var definition = trees.getPath(target);
            var targetFile = definition.getCompilationUnit();
            long first = lineAt(targetFile, trees.getSourcePositions().getStartPosition(targetFile, definition.getLeaf()));
            value = value.withFacts(Set.of(new Fact(files.get(targetFile), first, first, "dispatch_target_method", true)));
            if (merged == null) {
                merged = value;
            } else {
                var common = join(merged, value);
                if (common.origin == Origin.UNKNOWN) return UNKNOWN;
                merged = common.withFacts(union(merged.facts, value.facts));
            }
        }
        return merged == null ? UNKNOWN : explained(merged, invocation, "verified_dispatch_return");
    }

    private Value unresolvedHelper(TypeElement owner, MethodInvocationTree invocation, List<Value> args) {
        var result = UNKNOWN;
        if (owner.getKind().isInterface()) {
            for (int i = 0; i < args.size(); i++) {
                if (args.get(i).origin == Origin.FIXED_VALUE) {
                    result = explained(result.withFacts(args.get(i).facts), invocation.getArguments().get(i),
                        "fixed_argument_" + (i + 1) + "_at_unresolved_call");
                }
            }
            if (!result.facts.isEmpty()) result = explained(result, invocation, "helper_return_unresolved");
        }
        return result;
    }

    private Value analyzeHelper(ExecutableElement target, MethodInvocationTree invocation, List<Value> args) {
        var definition = trees.getPath(target);
        if (depth >= MAX_HELPER_DEPTH || !inSnapshot(definition)
                || !(definition.getLeaf() instanceof MethodTree method) || method.getBody() == null
                || target.isVarArgs() || args.size() != target.getParameters().size()) return UNKNOWN;

        var returned = new ArrayList<Value>();
        var frame = nested(definition, returned);
        var env = new HashMap<Element, Value>();
        for (int i = 0; i < args.size(); i++) {
            var arg = args.get(i);
            var bound = new Value(arg.origin, arg.literal, Set.of(), Set.of(), Set.of(), arg.facts);
            env.put(target.getParameters().get(i),
                explained(bound, invocation.getArguments().get(i), "actual_argument_" + (i + 1)));
        }
        boolean fallsThrough = frame.statement(child(definition, method.getBody()), env, ENTRY);
        if (fallsThrough || frame.unsupported || returned.isEmpty()) return UNKNOWN;
        return atCall(returned.stream().reduce(PathLocalFlow::join).orElseThrow(), invocation, "verified_helper_call");
    }

    private Value binary(TreePath path, BinaryTree tree, Map<Element, Value> env, Controls controls) {
        var leftPath = child(path, tree.getLeftOperand());
        var rightPath = child(path, tree.getRightOperand());
        var left = expression(leftPath, env, controls);
        if (left.literal instanceof Boolean truth
                && (tree.getKind() == Tree.Kind.CONDITIONAL_AND || tree.getKind() == Tree.Kind.CONDITIONAL_OR)) {
            boolean skipsRight = tree.getKind() == Tree.Kind.CONDITIONAL_AND ? !truth : truth;
            return skipsRight ? left : expression(rightPath, env, controls).withLines(left.lines);
        }
        var right = expression(rightPath, env, controls);
        var combined = combine(left, right);
        if (dispatch != null && (tree.getKind() == Tree.Kind.EQUAL_TO || tree.getKind() == Tree.Kind.NOT_EQUAL_TO)
                && ((left.literal instanceof String && rightPath.getLeaf().getKind() == Tree.Kind.NULL_LITERAL)
                    || (right.literal instanceof String && leftPath.getLeaf().getKind() == Tree.Kind.NULL_LITERAL))) {
            return literal(tree, tree.getKind() == Tree.Kind.NOT_EQUAL_TO)
                .withLines(combined.lines).withFacts(combined.facts);
        }
        var resultType = trees.getTypeMirror(path);
        if (tree.getKind() == Tree.Kind.PLUS && resultType != null && resultType.toString().equals("java.lang.String")) {
            return combined.withLines(Set.of(line.applyAsLong(tree)));
        }
        var leftType = trees.getTypeMirror(leftPath);
        var rightType = trees.getTypeMirror(rightPath);
        if (!(left.literal instanceof Integer a) || !(right.literal instanceof Integer b)
                || leftType == null || rightType == null || leftType.getKind() != TypeKind.INT
                || rightType.getKind() != TypeKind.INT) return UNKNOWN;
        Object value = switch (tree.getKind()) {
            case PLUS -> a + b;
            case MINUS -> a - b;
            case MULTIPLY -> a * b;
            case DIVIDE -> b == 0 ? null : a / b;
            case REMAINDER -> b == 0 ? null : a % b;
            case LESS_THAN -> a < b;
            case LESS_THAN_EQUAL -> a <= b;
            case GREATER_THAN -> a > b;
            case GREATER_THAN_EQUAL -> a >= b;
            case EQUAL_TO -> a.equals(b);
            case NOT_EQUAL_TO -> !a.equals(b);
            default -> null;
        };
        return value == null ? UNKNOWN : literal(tree, value).withLines(combined.lines).withFacts(combined.facts);
    }

    private Value expression(TreePath path, Map<Element, Value> env, Controls controls) {
        if (--budget < 0) return UNKNOWN;
        var tree = path.getLeaf();
        if (tree instanceof LiteralTree value) return literal(tree, value.getValue());
        if (tree instanceof ParenthesizedTree p) return expression(child(path, p.getExpression()), env, controls);
        if (files != null && tree instanceof TypeCastTree cast) {
            var type = trees.getTypeMirror(path);
            var input = child(path, cast.getExpression());
            while (input.getLeaf() instanceof ParenthesizedTree p) input = child(input, p.getExpression());
            var operation = collectionOperation(input);
            if (type != null && type.toString().equals(STRING) && operation != null && operation.reads()) {
                return expression(input, env, controls);
            }
        }
        if (tree instanceof IdentifierTree || tree instanceof MemberSelectTree) {
            var symbol = trees.getElement(path);
            if (local(symbol)) return env.getOrDefault(symbol, UNKNOWN);
            if (symbol instanceof VariableElement variable) {
                var value = literal(tree, variable.getConstantValue());
                return files != null && value.origin == Origin.UNKNOWN ? configuration(variable, tree) : value;
            }
        }
        if (tree instanceof BinaryTree binary) return binary(path, binary, env, controls);
        if (files != null && tree instanceof ArrayAccessTree access) {
            var array = expression(child(path, access.getExpression()), env, controls);
            var index = expression(child(path, access.getIndex()), env, controls);
            if (array.origin == Origin.HTTP_PARAMETER_ARRAY && index.literal instanceof Integer at && at >= 0) {
                return propagated(tree, array, Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION, HTTP_ARRAY_ELEMENT);
            }
        }
        if (tree instanceof ConditionalExpressionTree select) {
            var condition = expression(child(path, select.getCondition()), env, controls);
            if (condition.literal instanceof Boolean truth) {
                var selected = truth ? select.getTrueExpression() : select.getFalseExpression();
                var context = selected(controls, condition, select, truth ? "conditional_true" : "conditional_false", null);
                return expression(child(path, selected), env, context).withLines(condition.lines).withFacts(context.facts());
            }
            return join(expression(child(path, select.getTrueExpression()), env, controls),
                expression(child(path, select.getFalseExpression()), env, controls));
        }
        if (tree instanceof NewClassTree created && created.getClassBody() == null) {
            return call(path, null, created.getArguments(), env, controls);
        }
        if (tree instanceof MethodInvocationTree invoked) {
            var receiver = invoked.getMethodSelect() instanceof MemberSelectTree member
                ? child(child(path, member), member.getExpression()) : null;
            return call(path, receiver, invoked.getArguments(), env, controls);
        }
        return UNKNOWN;
    }

    private static boolean hasWrites(Tree expression) {
        return Boolean.TRUE.equals(new TreeScanner<Boolean, Void>() {
            @Override public Boolean visitAssignment(AssignmentTree node, Void unused) { return true; }
            @Override public Boolean visitCompoundAssignment(CompoundAssignmentTree node, Void unused) { return true; }
            @Override public Boolean visitUnary(UnaryTree node, Void unused) {
                return switch (node.getKind()) {
                    case PREFIX_INCREMENT, PREFIX_DECREMENT, POSTFIX_INCREMENT, POSTFIX_DECREMENT -> true;
                    default -> super.visitUnary(node, unused);
                };
            }
            @Override public Boolean reduce(Boolean first, Boolean second) {
                return Boolean.TRUE.equals(first) || Boolean.TRUE.equals(second);
            }
        }.scan(expression, null));
    }

    /** Nested writes are outside the modeled expression set. Forget bindings before proceeding. */
    private Value read(TreePath path, Map<Element, Value> env, Controls controls) {
        if (!hasWrites(path.getLeaf())) return expression(path, env, controls);
        if (returns != null) unsupported = true;
        env.clear();
        return UNKNOWN;
    }

    private boolean branch(TreePath path, IfTree branch, Map<Element, Value> env, Controls controls) {
        var predicate = child(path, branch.getCondition());
        var condition = read(predicate, env, controls);
        if (condition.literal instanceof Boolean truth) {
            var body = truth ? branch.getThenStatement() : branch.getElseStatement();
            var skipped = truth ? branch.getElseStatement() : branch.getThenStatement();
            var context = selected(controls, condition, branch, truth ? "if_true" : "if_false", skipped);
            return body == null || statement(child(path, body), env, context);
        }
        var left = new HashMap<>(env);
        var right = new HashMap<>(env);
        var trueControls = controls;
        if (files != null) {
            notePathCheck(predicate, true, left);
            notePathCheck(predicate, false, right);
            var guards = new LinkedHashSet<>(controls.headerGuards());
            collectPositiveHeaderGuards(predicate, env, guards);
            trueControls = new Controls(controls.lines(), controls.facts(), guards);
        }
        boolean continuesLeft = statement(child(path, branch.getThenStatement()), left, trueControls);
        boolean continuesRight = branch.getElseStatement() == null
            || statement(child(path, branch.getElseStatement()), right, controls);
        if (continuesLeft && continuesRight) {
            merge(env, left, right);
        } else {
            env.clear();
            if (continuesLeft) env.putAll(left);
            if (continuesRight) env.putAll(right);
        }
        return continuesLeft || continuesRight;
    }

    private Element pathLocal(TreePath expression) {
        while (expression.getLeaf() instanceof ParenthesizedTree p) {
            expression = child(expression, p.getExpression());
        }
        return expression.getLeaf() instanceof IdentifierTree ? trees.getElement(expression) : null;
    }

    private void notePathCheck(TreePath predicate, boolean outcome, Map<Element, Value> env) {
        var tree = predicate.getLeaf();
        if (tree instanceof ParenthesizedTree p) {
            notePathCheck(child(predicate, p.getExpression()), outcome, env);
        } else if (tree instanceof UnaryTree unary && tree.getKind() == Tree.Kind.LOGICAL_COMPLEMENT) {
            notePathCheck(child(predicate, unary.getExpression()), !outcome, env);
        } else if (outcome && tree instanceof MethodInvocationTree call && call.getArguments().size() == 1
                && call.getMethodSelect() instanceof MemberSelectTree member) {
            var check = sites.get(tree);
            if (check == null || !check.role().equals("path_prefix_check")
                    || !check.parameters().equals(List.of(PATH))) return;
            var receiver = pathLocal(child(child(predicate, member), member.getExpression()));
            var base = env.get(pathLocal(child(predicate, call.getArguments().get(0))));
            var current = env.get(receiver);
            if (receiver == null || base == null || current == null
                    || (base.origin != Origin.FIXED_VALUE && base.origin != Origin.CONFIGURATION_VALUE)
                    || current.pathForm == null || base.pathForm == null
                    || current.pathForm.normalized() == base.pathForm.normalized()
                    || current.pathForm.real() != base.pathForm.real()) return;
            var form = current.pathForm;
            var facts = List.of(fact(form.normalized(), "path_boundary_operand_normalization"),
                fact(base.pathForm.normalized(), "path_boundary_base_normalization"),
                fact(tree, form.real() ? "path_boundary_real_check" : "path_boundary_lexical_check"));
            env.put(receiver, current.withPathForm(new PathForm(form.normalized(), form.real(), facts)));
        }
    }

    private void collectPositiveHeaderGuards(TreePath predicate, Map<Element, Value> env, Set<HeaderGuard> guards) {
        var tree = predicate.getLeaf();
        if (tree instanceof ParenthesizedTree parentheses) {
            collectPositiveHeaderGuards(child(predicate, parentheses.getExpression()), env, guards);
        } else if (tree instanceof BinaryTree binary && binary.getKind() == Tree.Kind.CONDITIONAL_AND) {
            collectPositiveHeaderGuards(child(predicate, binary.getLeftOperand()), env, guards);
            collectPositiveHeaderGuards(child(predicate, binary.getRightOperand()), env, guards);
        } else if (tree instanceof MethodInvocationTree call && call.getArguments().isEmpty()
                && call.getMethodSelect() instanceof MemberSelectTree member
                && trees.getElement(predicate) instanceof ExecutableElement method
                && method.getSimpleName().contentEquals("hasMoreElements")
                && method.getEnclosingElement() instanceof TypeElement owner
                && owner.getQualifiedName().contentEquals("java.util.Enumeration")) {
            var receiver = trees.getElement(child(child(predicate, member), member.getExpression()));
            var binding = env.getOrDefault(receiver, UNKNOWN);
            if (binding.origin == Origin.HTTP_HEADER_ENUMERATION) {
                guards.add(new HeaderGuard(receiver, binding, fact(tree, "header_availability_guard_true")));
            }
        }
    }

    private static Object switchKey(Object value) {
        return value instanceof Character character ? (int) character : value;
    }

    private static TreePath unparenthesized(TreePath path) {
        while (path.getLeaf() instanceof ParenthesizedTree parens) path = child(path, parens.getExpression());
        return path;
    }

    private Element enumerationReceiver(TreePath path, String name) {
        path = unparenthesized(path);
        if (path.getLeaf() instanceof MethodInvocationTree call && call.getArguments().isEmpty()
                && call.getMethodSelect() instanceof MemberSelectTree member
                && trees.getElement(path) instanceof ExecutableElement method
                && method.getSimpleName().contentEquals(name)
                && method.getEnclosingElement().toString().equals("java.util.Enumeration")) {
            return pathLocal(child(child(path, member), member.getExpression()));
        }
        return null;
    }

    private boolean nonemptyHeaderValues(TreePath predicate, Element values) {
        predicate = unparenthesized(predicate);
        if (values.equals(enumerationReceiver(predicate, "hasMoreElements"))) return true;
        if (!(predicate.getLeaf() instanceof BinaryTree and) || and.getKind() != Tree.Kind.CONDITIONAL_AND
                || !values.equals(enumerationReceiver(child(predicate, and.getRightOperand()), "hasMoreElements"))) return false;
        var left = unparenthesized(child(predicate, and.getLeftOperand()));
        if (!(left.getLeaf() instanceof BinaryTree test) || test.getKind() != Tree.Kind.NOT_EQUAL_TO) return false;
        var first = unparenthesized(child(left, test.getLeftOperand()));
        var second = unparenthesized(child(left, test.getRightOperand()));
        return (first.getLeaf().getKind() == Tree.Kind.NULL_LITERAL && values.equals(pathLocal(second)))
            || (second.getLeaf().getKind() == Tree.Kind.NULL_LITERAL && values.equals(pathLocal(first)));
    }

    private boolean headerNameLoop(TreePath path, WhileLoopTree loop, Map<Element, Value> env, Controls controls) {
        // Model the normal exit with a fixed fallback and one guarded assignment followed by break.
        if (files == null || returns != null || !(loop.getStatement() instanceof BlockTree body)) return false;
        var names = enumerationReceiver(child(path, loop.getCondition()), "hasMoreElements");
        var input = env.getOrDefault(names, UNKNOWN);
        if (input.origin != Origin.HTTP_HEADER_NAME_ENUMERATION) return false;
        var statements = body.getStatements();
        int size = statements.size();
        if (size < 3 || !(statements.get(0) instanceof VariableTree name) || name.getInitializer() == null
                || !(statements.get(size - 2) instanceof VariableTree values) || values.getInitializer() == null
                || !(statements.get(size - 1) instanceof IfTree select) || select.getElseStatement() != null
                || !(select.getThenStatement() instanceof BlockTree exit) || exit.getStatements().size() != 2
                || !(exit.getStatements().get(0) instanceof ExpressionStatementTree write)
                || !(write.getExpression() instanceof AssignmentTree assign)
                || !(exit.getStatements().get(1) instanceof BreakTree jump) || jump.getLabel() != null) return false;
        var block = child(path, body);
        var namePath = child(block, name);
        var readName = unparenthesized(child(namePath, name.getInitializer()));
        var readType = trees.getTypeMirror(readName);
        if (readName.getLeaf() instanceof TypeCastTree cast && readType != null && readType.toString().equals(STRING)) {
            readName = child(readName, cast.getExpression());
        }
        if (!names.equals(enumerationReceiver(readName, "nextElement"))
                || !(trees.getElement(namePath) instanceof VariableElement nameSymbol)
                || !nameSymbol.asType().toString().equals(STRING)) return false;
        var valuesPath = child(block, values);
        var readValues = unparenthesized(child(valuesPath, values.getInitializer()));
        if (!(readValues.getLeaf() instanceof MethodInvocationTree call) || call.getArguments().size() != 1
                || !nameSymbol.equals(pathLocal(child(readValues, call.getArguments().get(0))))
                || !(trees.getElement(readValues) instanceof ExecutableElement method)
                || !method.getSimpleName().contentEquals("getHeaders")
                || !"external_input_api".equals(PathEvidenceProbe.role(method.getEnclosingElement().toString(), "getHeaders"))
                || httpRead(readValues, "getHeaders").origin != Origin.HTTP_HEADER_ENUMERATION) return false;
        var selected = child(block, select);
        var valuesSymbol = trees.getElement(valuesPath);
        if (valuesSymbol == null || !nonemptyHeaderValues(child(selected, select.getCondition()), valuesSymbol)) return false;
        var assignment = child(child(child(selected, exit), write), assign);
        var target = pathLocal(child(assignment, assign.getVariable()));
        var fallback = env.getOrDefault(target, UNKNOWN);
        if (!local(target) || fallback.origin != Origin.FIXED_VALUE
                || !nameSymbol.equals(pathLocal(child(assignment, assign.getExpression())))) return false;

        var facts = new LinkedHashSet<>(controls.facts());
        for (var statement : statements.subList(1, size - 2)) {
            if (!(statement instanceof IfTree skip) || skip.getElseStatement() != null
                    || hasWrites(skip.getCondition())) return false;
            var then = skip.getThenStatement();
            if (then instanceof BlockTree wrapper && wrapper.getStatements().size() == 1) {
                then = wrapper.getStatements().get(0);
            }
            if (!(then instanceof ContinueTree next) || next.getLabel() != null) return false;
            if (Boolean.TRUE.equals(expression(child(child(block, skip), skip.getCondition()), env, controls).literal)) {
                return false;
            }
            facts.add(fact(skip.getCondition(), "header_name_loop_filter"));
        }
        facts.add(fact(loop.getCondition(), "header_name_loop_guard"));
        facts.add(fact(values.getInitializer(), "header_name_values_lookup"));
        facts.add(fact(select.getCondition(), "header_name_values_guard"));
        facts.add(fact(jump, "header_name_loop_exit"));
        facts.addAll(fallback.facts);
        var result = propagated(readName.getLeaf(), input, Origin.POSSIBLE_EXTERNAL_INPUT_IN_EXPRESSION,
                                "header_name_element").withFacts(facts);
        env.clear();
        env.put(target, explained(result, assign, "header_name_selected_assignment"));
        return true;
    }

    private static boolean containsJump(Tree action) {
        return Boolean.TRUE.equals(new TreeScanner<Boolean, Void>() {
            @Override public Boolean visitBreak(BreakTree node, Void unused) { return true; }
            @Override public Boolean visitContinue(ContinueTree node, Void unused) { return true; }
            @Override public Boolean reduce(Boolean a, Boolean b) {
                return Boolean.TRUE.equals(a) || Boolean.TRUE.equals(b);
            }
        }.scan(action, null));
    }

    private boolean unresolvedSwitch(Map<Element, Value> env) {
        env.clear();
        if (returns != null) unsupported = true;
        return true;
    }

    private boolean constantSwitch(TreePath path, SwitchTree branch, Map<Element, Value> env, Controls controls) {
        var selector = read(child(path, branch.getExpression()), env, controls);
        if (!(selector.literal instanceof Character || selector.literal instanceof Integer || selector.literal instanceof String)) {
            return unresolvedSwitch(env);
        }
        int match = -1;
        int fallback = -1;
        var cases = branch.getCases();
        for (int i = 0; i < cases.size(); i++) {
            var entry = cases.get(i);
            if (entry.getExpressions().isEmpty()) fallback = i;
            for (var label : entry.getExpressions()) {
                var labelPath = child(child(path, entry), label);
                var symbol = trees.getElement(labelPath);
                var value = symbol instanceof VariableElement variable && variable.getConstantValue() != null
                    ? variable.getConstantValue() : expression(labelPath, env, ENTRY).literal;
                if (value == null) return unresolvedSwitch(env);
                if (Objects.equals(switchKey(selector.literal), switchKey(value))) match = i;
            }
        }
        int start = match >= 0 ? match : fallback;
        if (start < 0) return true;
        for (var entry : cases.subList(start, cases.size())) {
            var actions = entry.getStatements();
            boolean unsupportedJump = actions == null ? containsJump(entry.getBody()) : actions.stream().anyMatch(action ->
                action instanceof BreakTree jump ? jump.getLabel() != null : containsJump(action));
            if (unsupportedJump) return unresolvedSwitch(env);
        }
        var context = selected(controls, selector, branch, "constant_switch_selector", null);
        var facts = union(context.facts(), Set.of(fact(cases.get(start), "switch_case_selected")));
        boolean fallThrough = false;
        for (int i = 0; i < cases.size(); i++) {
            var entry = cases.get(i);
            if (i == start || fallThrough) {
                fallThrough = entry.getCaseKind() == CaseTree.CaseKind.STATEMENT
                    && entry.getStatements().stream().noneMatch(action -> action instanceof BreakTree);
                continue;
            }
            long next = i + 1 < cases.size() ? line.applyAsLong(cases.get(i + 1)) : Long.MAX_VALUE;
            exclude(facts, entry, line.applyAsLong(entry) + 1, next);
        }
        context = new Controls(context.lines(), facts, context.headerGuards());
        for (var entry : cases.subList(start, cases.size())) {
            var entryPath = child(path, entry);
            if (entry.getCaseKind() == CaseTree.CaseKind.RULE) {
                var body = entry.getBody();
                if (body instanceof ExpressionTree) {
                    if (returns != null) unsupported = true;
                    else read(child(entryPath, body), env, context);
                    return true;
                }
                return statement(child(entryPath, body), env, context);
            }
            for (var action : entry.getStatements()) {
                if (action instanceof BreakTree) return true;
                if (!statement(child(entryPath, action), env, context)) return false;
            }
        }
        return true;
    }

    private boolean statement(TreePath path, Map<Element, Value> env, Controls controls) {
        if (--budget < 0) {
            if (returns != null) unsupported = true;
            return false;
        }
        var tree = path.getLeaf();
        if (tree instanceof BlockTree block) {
            for (var inner : block.getStatements()) if (!statement(child(path, inner), env, controls)) return false;
        } else if (tree instanceof VariableTree local) {
            var symbol = trees.getElement(path);
            var initializer = local.getInitializer();
            var value = newLocalCollection(path, symbol, initializer);
            if (value == UNKNOWN && initializer != null) value = read(child(path, initializer), env, controls);
            if (local(symbol)) env.put(symbol, explained(localBinding(symbol, value).under(controls).definedAt(line.applyAsLong(tree)),
                tree, "local_definition"));
        } else if (tree instanceof ExpressionStatementTree expression) {
            var expressionPath = child(path, expression.getExpression());
            if (expression.getExpression() instanceof AssignmentTree assign) {
                var target = trees.getElement(child(expressionPath, assign.getVariable()));
                var value = read(child(expressionPath, assign.getExpression()), env, controls);
                if (local(target)) env.put(target, explained(localBinding(target, value).under(controls).definedAt(line.applyAsLong(tree)),
                    tree, "local_assignment"));
                else if (returns != null) unsupported = true;
            } else if (updateCollection(expressionPath, env, controls) || isolatedBuilderMutation(expressionPath)) {
                return true;
            } else if (returns != null) {
                unsupported = true;
            } else {
                read(expressionPath, env, controls);
            }
        } else if (tree instanceof IfTree branch) {
            return branch(path, branch, env, controls);
        } else if (tree instanceof SwitchTree branch && files != null) {
            return constantSwitch(path, branch, env, controls);
        } else if (tree instanceof WhileLoopTree loop && headerNameLoop(path, loop, env, controls)) {
            return true;
        } else if (tree instanceof TryTree attempt && returns == null) {
            var inside = new HashMap<>(env);
            for (var resource : attempt.getResources()) {
                if (resource instanceof VariableTree) statement(child(path, resource), inside, controls);
            }
            boolean normalExit = statement(child(path, attempt.getBlock()), inside, controls);
            // Catch/finally may enter at unknown points; do not carry aliases through the try.
            env.clear();
            return normalExit || !attempt.getCatches().isEmpty() || attempt.getFinallyBlock() != null;
        } else if (tree instanceof ReturnTree returned) {
            if (returned.getExpression() != null) {
                var value = read(child(path, returned.getExpression()), env, controls).under(controls);
                if (returns != null) returns.add(explained(value, tree, "helper_return"));
            }
            return false;
        } else if (tree instanceof ThrowTree || tree instanceof BreakTree || tree instanceof ContinueTree) {
            if (returns != null) unsupported = true;
            return false;
        } else {
            if (returns != null) unsupported = true;
            env.clear();
        }
        return true;
    }
}

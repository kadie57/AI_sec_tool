import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.util.*;
import javax.lang.model.element.*;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;

/** Resolves bounded factory returns from typed source and pinned classpath resources. */
final class PathFactoryDispatch {
    record Location(String file, long line, String role) {}
    record Property(String file, long line, String value) {}
    record Receiver(Set<TypeElement> types, Set<Location> evidence) {}

    private final Trees trees;
    private final Types types;
    private final Elements elements;
    private final Map<CompilationUnitTree, String> files;
    private final Map<String, Property> properties;
    private final Map<ExecutableElement, Optional<Receiver>> factories = new HashMap<>();

    PathFactoryDispatch(Trees trees, Types types, Elements elements, Map<CompilationUnitTree, String> files,
                        Map<String, Property> properties) {
        this.trees = trees;
        this.types = types;
        this.elements = elements;
        this.files = files;
        this.properties = properties;
    }

    private static TreePath child(TreePath path, Tree tree) { return new TreePath(path, tree); }

    private boolean inSnapshot(TypeElement type) {
        var path = trees.getPath(type);
        return path != null && files.containsKey(path.getCompilationUnit());
    }

    TypeElement constructed(TreePath path) {
        if (path.getLeaf() instanceof NewClassTree call && call.getClassBody() == null
                && trees.getElement(path) instanceof ExecutableElement ctor
                && ctor.getEnclosingElement() instanceof TypeElement type) return type;
        return null;
    }

    Receiver exactObject(TreePath path) {
        var type = constructed(path);
        if (type == null || !inSnapshot(type)) return null;
        return new Receiver(Set.of(type), Set.of());
    }

    ExecutableElement methodOn(TypeElement type, ExecutableElement declaration) {
        var matches = elements.getAllMembers(type).stream().filter(ExecutableElement.class::isInstance)
            .map(ExecutableElement.class::cast)
            .filter(method -> method.equals(declaration) || elements.overrides(method, declaration, type))
            .filter(method -> !method.getModifiers().contains(Modifier.ABSTRACT)).toList();
        return matches.size() == 1 ? matches.get(0) : null;
    }

    Receiver factory(ExecutableElement target) {
        if (!target.getModifiers().contains(Modifier.STATIC) || !target.getParameters().isEmpty()
                || !(types.asElement(target.getReturnType()) instanceof TypeElement result)
                || !inSnapshot(result)) return null;
        return factories.computeIfAbsent(target, key -> Optional.ofNullable(resolveFactory(key))).orElse(null);
    }

    private Location location(TreePath path, String role) {
        var unit = path.getCompilationUnit();
        long start = trees.getSourcePositions().getStartPosition(unit, path.getLeaf());
        return new Location(files.get(unit), start < 0 ? -1 : unit.getLineMap().getLineNumber(start), role);
    }

    private Receiver resolveFactory(ExecutableElement target) {
        var definition = trees.getPath(target);
        if (definition == null || !files.containsKey(definition.getCompilationUnit())
                || !(definition.getLeaf() instanceof MethodTree method) || method.getBody() == null) return null;
        var returns = new ArrayList<TreePath>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitClass(ClassTree node, Void ignored) { return null; }
            @Override public Void visitLambdaExpression(LambdaExpressionTree node, Void ignored) { return null; }
            @Override public Void visitReturn(ReturnTree node, Void ignored) {
                if (node.getExpression() != null) returns.add(child(getCurrentPath(), node.getExpression()));
                return null;
            }
        }.scan(child(definition, method.getBody()), null);
        if (returns.isEmpty() || returns.size() > 4) return null;

        var candidates = new LinkedHashSet<TypeElement>();
        var evidence = new LinkedHashSet<Location>();
        for (var returned : returns) {
            var value = unwrap(returned);
            var concrete = constructed(value);
            if (concrete == null) concrete = reflected(value, definition, target.getEnclosingElement(), evidence);
            if (concrete == null || !inSnapshot(concrete) || concrete.getModifiers().contains(Modifier.ABSTRACT)
                    || !types.isAssignable(concrete.asType(), target.getReturnType())) return null;
            candidates.add(concrete);
            evidence.add(location(returned, "factory_return_target"));
        }
        return new Receiver(Collections.unmodifiableSet(candidates), Collections.unmodifiableSet(evidence));
    }

    private static TreePath unwrap(TreePath path) {
        while (path.getLeaf() instanceof ParenthesizedTree || path.getLeaf() instanceof TypeCastTree) {
            path = child(path, path.getLeaf() instanceof ParenthesizedTree node
                ? node.getExpression() : ((TypeCastTree) path.getLeaf()).getExpression());
        }
        return path;
    }

    private List<TreePath> uses(TreePath scope, Element element) {
        var result = new ArrayList<TreePath>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitIdentifier(IdentifierTree node, Void ignored) {
                if (element.equals(trees.getElement(getCurrentPath()))) result.add(getCurrentPath());
                return null;
            }
        }.scan(scope, null);
        return result;
    }

    private TreePath initializer(TreePath reference, TreePath scope, int useCount) {
        var path = unwrap(reference);
        if (!(path.getLeaf() instanceof IdentifierTree) || !(trees.getElement(path) instanceof VariableElement local)
                || (local.getKind() != ElementKind.LOCAL_VARIABLE && local.getKind() != ElementKind.RESOURCE_VARIABLE)
                || uses(scope, local).size() != useCount) return null;
        var declaration = trees.getPath(local);
        if (declaration == null || !(declaration.getLeaf() instanceof VariableTree var)
                || var.getInitializer() == null) return null;
        return unwrap(child(declaration, var.getInitializer()));
    }

    private boolean call(TreePath path, String owner, String name, int arity) {
        return path != null && path.getLeaf() instanceof MethodInvocationTree invocation
            && invocation.getArguments().size() == arity
            && trees.getElement(path) instanceof ExecutableElement method && method.getSimpleName().contentEquals(name)
            && method.getEnclosingElement() instanceof TypeElement type && type.getQualifiedName().contentEquals(owner);
    }

    private static TreePath argument(TreePath path) {
        return child(path, ((MethodInvocationTree) path.getLeaf()).getArguments().get(0));
    }

    private static TreePath receiver(TreePath path) {
        var select = ((MethodInvocationTree) path.getLeaf()).getMethodSelect();
        return select instanceof MemberSelectTree member ? child(child(path, select), member.getExpression()) : null;
    }

    private TreePath expand(TreePath path, TreePath scope) {
        if (path == null) return null;
        path = unwrap(path);
        return path.getLeaf() instanceof IdentifierTree ? initializer(path, scope, 1) : path;
    }

    private TypeElement reflected(TreePath value, TreePath scope, Element factoryOwner, Set<Location> evidence) {
        var build = expand(value, scope);
        if (!call(build, "java.lang.reflect.Constructor", "newInstance", 0)) return null;
        var constructor = expand(receiver(build), scope);
        if (!call(constructor, "java.lang.Class", "getConstructor", 0)) return null;
        var loadClass = expand(receiver(constructor), scope);
        if (!call(loadClass, "java.lang.Class", "forName", 1)) return null;
        var className = expand(argument(loadClass), scope);
        if (className == null || !(className.getLeaf() instanceof BinaryTree plus) || plus.getKind() != Tree.Kind.PLUS
                || !(plus.getLeftOperand() instanceof LiteralTree literal) || !(literal.getValue() instanceof String prefix)
                || !prefix.matches("(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)+")) return null;
        var read = child(className, plus.getRightOperand());
        var property = resourceProperty(read, scope, factoryOwner);
        if (property == null) return null;
        var concrete = elements.getTypeElement(prefix + property.value());
        if (concrete != null) {
            evidence.add(new Location(property.file(), property.line(), "factory_resource_target"));
            evidence.add(location(loadClass, "factory_reflective_class"));
        }
        return concrete;
    }

    private Property resourceProperty(TreePath read, TreePath scope, Element factoryOwner) {
        if (!call(read, "java.util.Properties", "getProperty", 1)
                || !(argument(read).getLeaf() instanceof LiteralTree keyLiteral)
                || !(keyLiteral.getValue() instanceof String key)) return null;
        var props = receiver(read);
        if (props == null || !(props.getLeaf() instanceof IdentifierTree)) return null;
        var init = initializer(props, scope, 2);
        var type = init == null ? null : constructed(init);
        if (init == null || !(init.getLeaf() instanceof NewClassTree create) || !create.getArguments().isEmpty()
                || type == null || !type.getQualifiedName().contentEquals("java.util.Properties")) return null;
        var occurrences = uses(scope, trees.getElement(props));
        var other = occurrences.stream().filter(path -> path.getLeaf() != props.getLeaf()).findFirst().orElseThrow();
        var load = other.getParentPath().getParentPath();
        if (!call(load, "java.util.Properties", "load", 1) || receiver(load) == null
                || receiver(load).getLeaf() != other.getLeaf() || !precedesInBlock(load, read)) return null;
        var stream = argument(load);
        if (!(stream.getLeaf() instanceof IdentifierTree)) return null;
        var open = initializer(stream, scope, 2);
        if (!call(open, "java.lang.ClassLoader", "getResourceAsStream", 1)
                || !(argument(open).getLeaf() instanceof LiteralTree resourceLiteral)
                || !(resourceLiteral.getValue() instanceof String resource)) return null;
        var second = uses(scope, trees.getElement(stream)).stream()
            .filter(path -> path.getLeaf() != stream.getLeaf()).findFirst().orElseThrow().getParentPath();
        if (!(second.getLeaf() instanceof BinaryTree comparison) || comparison.getKind() != Tree.Kind.EQUAL_TO
                || !(comparison.getLeftOperand().getKind() == Tree.Kind.NULL_LITERAL
                     || comparison.getRightOperand().getKind() == Tree.Kind.NULL_LITERAL)) return null;
        var loader = receiver(open);
        if (!call(loader, "java.lang.Class", "getClassLoader", 0)) return null;
        var owner = receiver(loader);
        if (owner == null || !(owner.getLeaf() instanceof MemberSelectTree literal)
                || !literal.getIdentifier().contentEquals("class")
                || !factoryOwner.equals(trees.getElement(child(owner, literal.getExpression())))) return null;
        return properties.get(resource + ":" + key);
    }

    private static boolean precedesInBlock(TreePath load, TreePath read) {
        var statement = load.getParentPath();
        if (!(statement.getLeaf() instanceof ExpressionStatementTree)
                || !(statement.getParentPath().getLeaf() instanceof BlockTree block)) return false;
        for (var path = read; path.getParentPath() != null; path = path.getParentPath()) {
            if (path.getParentPath().getLeaf() == block) {
                var statements = block.getStatements();
                return statements.indexOf(statement.getLeaf()) < statements.indexOf(path.getLeaf());
            }
        }
        return false;
    }
}

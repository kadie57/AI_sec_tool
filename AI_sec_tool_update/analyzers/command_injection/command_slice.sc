import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, CfgNode}

@main def exec() = {
  {SNAPSHOT_IMPORT}
  val limit = {PATH_LIMIT}
  def fileName(node: AstNode): String = node.file.name.headOption.getOrElse("").stripPrefix("/project/")
  val endpoints = scala.util.Using.resource(scala.io.Source.fromFile("/work/endpoints.tsv", "UTF-8")) { file =>
    file.getLines().map(_.split("\t", -1)).toList
  }
  val calls = cpg.call.l.groupBy(call => (fileName(call), call.lineNumber.getOrElse(0), call.name))
  def matching(row: Array[String]) = calls.getOrElse((row(2), row(3).toInt, row(4)), List.empty)
  val allowed = endpoints.filter(_(0) == "allow").groupMap(_(1))(_(2).toInt)
  def trace(group: String, channel: String): Unit = {
    def emit(fields: Any*): Unit = println((channel +: fields).mkString("\t"))
    val reads = endpoints.filter(_(0) == group).flatMap { row =>
      val matches = matching(row)
      emit("SOURCE", row(1), matches.size)
      if (matches.size == 1) Some(matches.head -> row(1).toInt) else None
    }
    val sourceIds = reads.map((call, id) => call.id -> id).toMap
    endpoints.filter(_(0) == "sink").foreach { row =>
      val symbol = row(6) + "." + row(4) + ":"
      val located = matching(row)
      val typed = located.filter(_.methodFullName.startsWith(symbol))
      // Java already attributed the sink. Bind an unresolved CPG call at a unique
      // source location with the same number of explicit Java arguments.
      val unresolved = "<unresolvedNamespace>." + row(4) + ":"
      val useJavaLocation = typed.isEmpty && located.size == 1 && located.headOption.exists { call =>
        // JavaSrc lowers an unattributed constructor to an ANY.<init> call.
        val unresolvedBuilder = row(6) == "java.lang.ProcessBuilder" && row(4) == "<init>" &&
          call.methodFullName.startsWith("ANY.<init>:") &&
          call.code.trim.matches("""(?s)new\s+(?:java\.lang\.)?ProcessBuilder\s*\(.*""")
        (call.methodFullName.startsWith(unresolved) || unresolvedBuilder) &&
          call.start.argument.l.count(_.argumentIndex > 0) == row(7).toInt
      }
      val matches = if (useJavaLocation) located else typed
      val args = matches.iterator.argument(row(5).toInt).l
      if (group == "source" && useJavaLocation && args.size == 1)
        println(s"COMMAND_SINK_BINDING\t${row(1)}\tjava_location")
      emit("SINK", row(1), matches.size, args.size)
      if (reads.nonEmpty && matches.size == 1 && args.size == 1) {
        val candidates = if (group == "source") reads
                         else reads.filter(pair => allowed.get(row(1)).exists(_.contains(pair._2)))
        val paths = if (candidates.isEmpty) List.empty
                    else args.iterator.reachableByFlows(candidates.iterator.map(_._1)).take(limit + 1).l
        emit("COUNT", row(1), paths.size)
        paths.take(limit).zipWithIndex.foreach { (path, index) =>
          require(path.elements.last.id == args.head.id, "Flow ended outside the selected process argument")
          val origin = sourceIds(path.elements.head.id)
          path.elements.foreach { node =>
            val method = node match {
              case cfg: CfgNode => cfg.method.name
              case _ => ""
            }
            emit("NODE", row(1), index, origin, fileName(node), node.lineNumber.getOrElse(0),
                 method, node.getClass.getSimpleName)
          }
        }
      }
    }
  }
  trace("source", "PATH_FLOW")
  if (endpoints.exists(_(0) == "proposal")) trace("proposal", "COMMAND_PROPOSAL")
}

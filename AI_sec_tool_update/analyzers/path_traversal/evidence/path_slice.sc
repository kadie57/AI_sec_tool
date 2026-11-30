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
  def matchingExpression(row: Array[String], encoded: String) = {
    val code = new String(java.util.Base64.getDecoder.decode(encoded), java.nio.charset.StandardCharsets.UTF_8)
    matching(row).filter(_.code.trim == code.trim)
  }
  def matchingLibraryCall(row: Array[String]) = {
    // The Java probe supplies the exact call column and declaring type. Joern may omit the receiver in Call.code.
    val symbol = row(7) + "." + row(4) + ":"
    matching(row).filter(call =>
      call.columnNumber.contains(row(6).toInt) && call.methodFullName.startsWith(symbol))
  }
  def trace(group: String, channel: String): Unit = {
    def emit(fields: Any*): Unit = println((channel +: fields).mkString("\t"))
    val reads = endpoints.filter(_(0) == group).flatMap { row =>
      val matches =
        if (group != "proposal") matching(row)
        else if (row.length == 8) matchingLibraryCall(row)
        else matchingExpression(row, row(5))
      emit("SOURCE", row(1), matches.size)
      if (matches.size == 1) Some(matches.head -> row(1).toInt) else None
    }
    val sourceIds = reads.map((call, id) => call.id -> id).toMap
    endpoints.filter(_(0) == "sink").foreach { row =>
      val matches = if (row.length == 7) matchingExpression(row, row(6)) else matching(row)
      val args = matches.iterator.argument(row(5).toInt).l
      emit("SINK", row(1), matches.size, args.size)
      if (reads.nonEmpty && matches.size == 1 && args.size == 1) {
        val paths = args.iterator.reachableByFlows(reads.iterator.map(_._1)).take(limit + 1).l
        emit("COUNT", row(1), paths.size)
        paths.take(limit).zipWithIndex.foreach { (path, index) =>
          val first = path.elements.head
          require(path.elements.last.id == args.head.id, "Flow ended at an unverified file operand")
          val origin = sourceIds(first.id)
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
  if (endpoints.exists(_(0) == "proposal")) trace("proposal", "PATH_PROPOSAL")
}

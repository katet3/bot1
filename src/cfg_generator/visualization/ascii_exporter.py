from src.cfg_generator.model.cfg import CFG


class ASCIIExporter:
    def export(self, cfg: CFG) -> str:
        lines = []

        for block in cfg.blocks:
            lines.append(f"BLOCK B{block.id} [{block.start_offset}..{block.end_offset}]")

            if block.is_entry:
                lines.append("ENTRY")

            if block.is_exit:
                lines.append("EXIT")

            lines.append("Instructions:")

            for instruction in block.instructions:
                operands = instruction.operands or []

                lines.append(f"  {instruction.offset}: {instruction.mnemonic} {operands}")

            lines.append(f"Successors: {block.successors}")

            lines.append(f"Predecessors: {block.predecessors}")

            lines.append("")

        lines.append("EDGES")

        for edge in cfg.edges:
            lines.append(f"B{edge.source} --{edge.edge_type.name}--> B{edge.target}")

        return "\n".join(lines)

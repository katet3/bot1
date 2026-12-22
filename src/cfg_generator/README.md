# cfg_generator

[buildCfg](builder.py) собирает граф одного метода. Чтобы добавить вид перехода, проверьте три места.

1. [Классификация инструкций](utils/instruction_utils.py) определяет тип перехода и его цели.
2. [Начала блоков](analysis/leaders.py) задают границы для [разбиения](analysis/block_splitter.py).
3. [Обычные рёбра](analysis/edge_builder.py) и [рёбра исключений](analysis/exception_edges.py) связывают блоки и обновляют списки соседей.

[Формат графа и пример](../../docs/modules/cfg_generator.md) · [Экспорт TXT и PNG](visualization/) · [Тесты](../../tests/cfg_generator/)

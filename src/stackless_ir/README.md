# stackless_ir

[StacklessIRBuilder](builder.py) связывает блоки и проверяет типы стека на переходах. [BlockLowering](block_lowering.py) заменяет стековые операции внутри блока вычислениями с явными аргументами.

При изменении [модели](model.py) обновите [проверки типов и локальных переменных](validation.py), [текстовый вывод](text.py) и [чтение в Soot IR](../soot_ir/input.py). Для новой операции проверьте переход между двумя блоками и передачу результата.

[Пример запуска](../../docs/modules/stackless_ir.md) · [Сквозной тест обработчиков](../../tests/cfg_generator/test_handler_pipeline.py)

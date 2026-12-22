# Stackless IR

`StacklessIRBuilder().build(stack_method)` заменяет стек операндов [JCVM IR](jcvm_ir.md) именованными значениями. У каждой операции видны аргументы и результат.

| Поле | Что оно хранит |
| --- | --- |
| `Block.parameters` | Входные значения блока в порядке стека |
| `Block.statements` | Вычисления, чтение, запись и вызовы в порядке выполнения |
| `Block.terminator` | Условие перехода, возврат или выброс исключения |
| `Edge.arguments` | Значения для параметров следующего блока на обычном переходе |
| `Statement.offset`, `handler_indices` | Смещение исходной инструкции и активные обработчики |

При ошибке перехода сравните количество и типы `arguments` с `parameters` целевого блока. Для обращения к локальной переменной проверьте, определён ли её слот на всех входящих путях. `int` занимает два слота.

## Отдельный запуск

```bash
python -m src.stackless_ir examples/compiled/symdemo/symdemo.cap --output outputs/symdemo_stackless
```

Для каждого метода появятся TXT и JSON. Без `--output` команда пишет в `stackless_ir_output/`. Если апплет использует `invokeinterface`, запустите [main.py](main.md) с `--cap`. Основной конвейер определит сигнатуры через реестр API и указанные EXP.

[Исходники](../../src/stackless_ir/README.md) · [Перевести JSON в Soot IR](soot_ir.md)

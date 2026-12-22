# soot_ir

[SootIRBuilder](builder.py) создаёт программу из методов [Stackless IR](../stackless_ir/README.md). При ошибке преобразования выберите участок по её признаку.

| Признак | Файл |
| --- | --- |
| Не читается метод или нарушена структура входа | [input.py](input.py), [source_validation.py](source_validation.py) |
| Неверное имя или ключ CAP | [symbols.py](symbols.py) |
| Потерян тип ссылки | [reference_types.py](reference_types.py) |
| Неверно преобразована операция | [statements.py](statements.py) |
| Неверный переход или порядок обработчиков | [analysis.py](analysis.py) |
| Ошибка проверки типа или чтение переменной до присваивания | [validation.py](validation.py) |
| Ошибка только в тексте Jimple | [text.py](text.py) |

[Структура программы и запуск](../../docs/modules/soot_ir.md)

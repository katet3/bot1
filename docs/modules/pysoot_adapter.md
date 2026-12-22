# Создание объектов pysoot

Адаптер объединяет тела методов из [Soot IR](soot_ir.md) с объявлениями классов, полей и апплетов из CAP. Установите [зависимости pysoot](main.md) и используйте одну таблицу символов для обоих этапов.

```python
from src.paths import DEFAULT_CAP
from src.pipeline import buildAdaptedProgram, loadCap

program = buildAdaptedProgram(loadCap(DEFAULT_CAP))
program.requireResolvedSymbols()
for key, method in program.methods.items():
    print(key, method.name, len(method.blocks))
```

## Что передать загрузчику

[AngrLoader](angr_integration.md) принимает объект `AdaptedProgram` целиком.

| Поле | Для чего нужно |
| --- | --- |
| `classes`, `methods` | Объекты pysoot по имени класса и ключу метода |
| `metadata` | Иерархия, поля, токены, точки установки апплетов |
| `details[key]` | Исходные смещения, метки, обработчики и связи блоков |
| `external_methods`, `external_fields` | Ссылки на внешние методы и поля |
| `required_backend_features` | Операции, которые должен поддерживать движок |

При `AdapterError` проверьте совпадение объявлений и сигнатур. При `DependencyError` сверьте установленную ревизию с [requirements-pysoot.txt](../../requirements-pysoot.txt). JSON в `pysoot_output/` предназначен для просмотра. Для повторной загрузки создайте объект заново.

[Исходники](../../src/pysoot_adapter/README.md) · [Тесты](../../tests/pysoot_adapter/)

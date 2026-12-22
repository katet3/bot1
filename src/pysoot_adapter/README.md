# pysoot_adapter

[metadataFromCap](cap_metadata.py) собирает объявления. [PySootAdapter](builder.py) создаёт классы и методы pysoot. Связь между операциями и исходным CAP сохраняется в [MethodDetails](model.py).

Если меняете библиотеку, начните с [backend.py](backend.py) и [закреплённой ревизии](../../requirements-pysoot.txt). Для новой операции проверьте тип объекта pysoot, метку и исходное смещение.

[Пример и поля AdaptedProgram](../../docs/modules/pysoot_adapter.md) · [Тесты](../../tests/pysoot_adapter/test_adapter.py)

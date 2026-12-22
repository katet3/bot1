# cap_decompile

[CAPContainer](container/cap_container.py) выбирает компоненты одного пакета. [CAPFileBuilder](model/cap_file.py) разбирает их и связывает методы с Descriptor.

- Чтение ZIP и лимиты меняйте в [zip_reader.py](container/zip_reader.py).
- Форматы компонентов описаны в [components/](components/). Для проверки границ используйте [BinaryReader](components/binary_reader.py).
- Декодирование байткода находится в [method_info.py](model/method_info.py). При добавлении инструкции проверьте длину, знаковость операндов и смещение следующей инструкции.

[Формат входа и пример](../../docs/modules/cap_decompile.md) · [Тесты декодера](../../tests/cap_decompile/test_bytecode_decoding.py)

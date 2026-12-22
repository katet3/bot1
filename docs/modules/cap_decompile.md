# Чтение CAP

`loadCap(path)` проверяет архив, читает компоненты и связывает тела методов с описаниями из Descriptor. Результат — `CAPFile`.

```python
from src.paths import DEFAULT_CAP
from src.pipeline import loadCap

cap = loadCap(DEFAULT_CAP)
print(cap.header.package.aid.hex())
for method in cap.toModel():
    print(method.name, method.offset, len(method.bytecodes))
```

## Требования к архиву

- Все компоненты лежат непосредственно в одном каталоге `javacard/`. Нужны `Header`, `Directory`, `Import`, `ConstantPool`, `Class`, `Method`, `StaticField`, `RefLocation` и `Descriptor` с расширением `.cap`.
- Для библиотечного пакета `cap.applet` может быть `None`. Флаг Header, размер и число апплетов в Directory должны совпадать с содержимым.
- Допустимы ZIP без сжатия и Deflate. [ZipLimits](../../src/cap_decompile/container/zip_reader.py) по умолчанию разрешает до 1024 записей, 2 МиБ на запись и 16 МиБ суммарно после распаковки. Размер самого ZIP ограничен 16 МиБ.

## Смещения и ошибки

`CAPFile.toModel()` и `methodsFromCap(cap)` используют [один адаптер](../../src/jcvm_ir/adapter.py). `MethodInput.offset` отсчитывается от начала данных компонента Method. Чтобы получить его из `MethodInfo.offset`, прибавьте `1 + 8 * handler_count`. Смещения инструкций и обработчиков в `MethodInput` отсчитываются от начала тела.

При `BinaryParseError` проверьте границы компонента и длину операндов. Если разбор прошёл, а `toModel()` отклонил заголовок, проверьте флаги метода. [JCVM IR](jcvm_ir.md) принимает методы с телом. Для обычного заголовка к смещению метода прибавляется 2 байта, для расширенного — 4. От полученного адреса отсчитываются границы `try` и вход в `catch`.

[Исходники](../../src/cap_decompile/README.md) · [Тесты](../../tests/cap_decompile/) · [Спецификации](../../JC_spec/README.md)

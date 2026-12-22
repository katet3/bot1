# Soot IR и имена методов

`SootIRBuilder(symbols).buildProgram(methods)` регистрирует сигнатуры всех методов, затем строит их тела. Передавайте вместе методы одного пакета, чтобы разрешить внутренние вызовы.

## Перевод из JSON

Сначала [создайте Stackless IR](stackless_ir.md) для `symdemo`. Входом может быть каталог с `method_*.json` или один файл. Укажите отдельный выходной каталог.

```bash
python -m src.soot_ir outputs/symdemo_stackless --symbols examples/symbolic_execution/symdemo/symbols.json --output outputs/symdemo_soot
```

- `program.json` содержит методы и список `unresolved_symbols`. Если в нём остались ключи, дополните [таблицу символов](../guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md) и повторите перевод.
- `method_N.json` хранит локальные переменные, операции `Unit`, блоки и обработчики `Trap`. Переходы ссылаются на метки операций. Сопоставить их с байткодом помогает `source_map`.
- `method_N.jimple` показывает тот же метод в читаемом виде. Для [pysoot](pysoot_adapter.md) передавайте объект `Program` из Python.

## Как читать ключ

В `a0000000620101@1.6:c10:t3:m1` сначала указаны AID и версия пакета. Далее идут токен внешнего класса `c10`, тип ссылки `t3` и токен метода `m1`. В [symdemo](../../examples/symbolic_execution/symdemo/symbols.json) это `APDU.getBuffer`.

Внутренние ссылки используют `o` для смещения класса или `internal:t6:o` для смещения заголовка метода. Индекс в пуле констант в ключ не входит.

[Исходники](../../src/soot_ir/README.md) · [Смещения и адреса](../PROJECT.md)

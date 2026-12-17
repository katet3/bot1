# cfg_generator

`src.cfg_generator.builder.buildCfg` строит базовые блоки, обычные и исключительные рёбра.
Обработчики поступают как method-local `src.jcvm_ir.Handler` из `methodsFromCap`;
start/end/target проверяются и учитываются при разбиении. Стековую семантику
отдельно проверяет `jcvm_ir`.

Поддерживаются 32 условные формы, включая 16 `_w`, goto/switch/return и `athrow`.
После `athrow` обычного fallthrough нет; исключительные рёбра строятся по handlers.
`jsr/ret` явно отвергаются до построения блоков, поскольку их семантика не реализована.

Полная документация сопровождения: **[cfg_generator: архитектура, контракты и расширение](../../docs/modules/cfg_generator.md)**.

- [Общая архитектура проекта](../../docs/PROJECT.md)
- [Каталог каждого исходного модуля](../../docs/SOURCE_MAP.md)
- [Архитектурные решения](../../docs/DECISIONS.md)
- [Ограничения и технический долг](../../docs/KNOWN_LIMITS.md)
- [Проверки и примеры](../../docs/modules/testing_examples.md)

```powershell
.\.venv-angr10\Scripts\python.exe -m unittest discover -s tests/cfg_generator -t . -p "test_*.py" -v
```

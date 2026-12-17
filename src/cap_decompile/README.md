# cap_decompile

CAPContainer и CAPFileBuilder читают бинарные компоненты и связывают методы с Descriptor.
Для typed pipeline равнозначны `src.jcvm_ir.methodsFromCap(cap)` и `cap.toModel()`:
после D-07 оба возвращают `list[MethodInput]` с заголовком, сигнатурой, static flag
и method-local обработчиками. Старый неполный `Method` больше не создаётся.
Смена типа результата и координат описана в руководстве подсистемы.

По умолчанию `ZipLimits` допускает ZIP до 16 MiB, до 1024 записей, до 2 MiB
на запись и до 16 MiB суммарного заявленного распакованного размера. Ограничения
учитывают все записи, включая вспомогательные. Это политика анализатора;
настройка и точные границы описаны в [руководстве подсистемы](../../docs/modules/cap_decompile.md).

Проверки из корня проекта (99 тестов D-06–D-10, без angr/pysoot):

```powershell
.\.venv-angr10\Scripts\python.exe -m unittest discover -s tests/cap_decompile -t . -p "test_*.py" -v
```

Полная документация сопровождения: **[cap_decompile: архитектура, контракты и расширение](../../docs/modules/cap_decompile.md)**.

- [Общая архитектура проекта](../../docs/PROJECT.md)
- [Каталог каждого исходного модуля](../../docs/SOURCE_MAP.md)
- [Архитектурные решения](../../docs/DECISIONS.md)
- [Ограничения и технический долг](../../docs/KNOWN_LIMITS.md)
- [Проверки и примеры](../../docs/modules/testing_examples.md)

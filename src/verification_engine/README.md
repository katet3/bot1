# verification_engine

`Verifier.verify(method)` строит CFG и запускает четыре структурных правила. Для готового графа используйте `Verifier.verifyGraph(graph)`. Это не полная Java Card verification. Контекст индексирует только рёбра между существующими блоками; исходные рёбра сохраняются для диагностики. Ошибки объединяются в плоский список.

Полная документация сопровождения: **[verification_engine: архитектура, контракты и расширение](../../docs/modules/verification_engine.md)**.

- [Общая архитектура проекта](../../docs/PROJECT.md)
- [Каталог каждого исходного модуля](../../docs/SOURCE_MAP.md)
- [Архитектурные решения](../../docs/DECISIONS.md)
- [Ограничения и технический долг](../../docs/KNOWN_LIMITS.md)
- [Проверки и примеры](../../docs/modules/testing_examples.md)

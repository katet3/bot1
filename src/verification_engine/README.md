# verification_engine

[Verifier](verifier.py) задаёт порядок проверок. [RuleEngine](engine/rule_engine.py) строит индексы графа и собирает общий отчёт.

Для нового правила реализуйте [Rule.check](engine/rule_base.py) в [rules/](rules/). Верните список [VerificationError](model/verification_error.py) или пустой список и добавьте правило в `Verifier`. Проверьте исправный граф, нарушение и повторный запуск после исправления.

[Коды ошибок](../../docs/modules/verification_engine.md) · [Тесты](../../tests/verification_engine/)

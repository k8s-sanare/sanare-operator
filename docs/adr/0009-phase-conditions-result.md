# 0009. Фаза — для автомата, conditions — для причин неудачи, `result` — для исходов попыток

- Статус: принято
- Дата: 2026-12-17

## Контекст

`IncidentReconciler` ведёт инцидент по конечному автомату. Нужно отразить в status текущее состояние автомата, причину неудачи и итог обработки так, чтобы их читали и человек (`kubectl get`), и скрипты экспериментов (MTTR, доля исправленных).

Kubernetes API conventions не рекомендуют новые поля `phase` и предлагают conditions. Но состояния автомата взаимоисключающие и упорядоченные, а conditions описывают независимые наблюдения.

Рассмотренные варианты:

1. Только conditions (`Collecting=True`, `Applying=True` и т. д.).
2. Только `phase`, причины неудачи — отдельными фазами (`FailedPolicyNotFound`, …).
3. `phase` для автомата, condition `Failed` с reason для причин, `result` для исходов.

## Решение

Вариант 3.

- `status.phase` — enum состояний автомата; один Reconcile — не больше одного перехода, время перехода — `phaseTransitionTime`.
- Терминальные фазы — `Resolved` и `Failed`.
- Причина неудачи — condition `Failed=True` с машиночитаемым `reason` (`PolicyNotFound`, `InvalidProposal`, `PatchRejected`, `VerifyTimeout`, …) и `message` без сырых данных.
- `status.result` заполняется только исходом попытки воздействия на Deployment: `Resolved`, позже `RolledBack`, `AttemptsExhausted`, `CircuitOpen`, `Proposed` (DryRun). Неудачи до применения правки (`PolicyNotFound`, `SanitizerRejected`, …) `result` не заполняют.

## Последствия

- `kubectl get incident` показывает фазу и итог колонками; автомат читается по одному полю.
- Число причин неудачи растёт без изменения enum фаз.
- Доля исправленных считается по `result`, разбивка неудач — по `reason` condition `Failed`.
- В enum есть значения, которые автомат пока не использует: `Validating`, `AwaitingApproval` (режим Approval) и `Success`.

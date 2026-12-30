# 0011. Проверка результата: только по status и кластеру, реакция на события Deployment

- Статус: принято
- Дата: 2026-12-17

## Контекст

После применения правки нужно определить момент восстановления — он завершает отсчёт MTTR. Контекст в `ContextStore` теряется при рестарте оператора. Опрос с фиксированным интервалом добавляет к MTTR случайную задержку до величины интервала.

Рассмотренные варианты получения событий:

1. Только `RequeueAfter`.
2. `Owns(&Deployment{})`.
3. `Watches` на Deployment с отображением на инциденты по метке `target` (ADR 0003).
4. `Watches` с field index по `spec.targetRef`.

## Решение

- `Verifying` не использует `ContextStore`: `targetGeneration` и `phaseTransitionTime` лежат в status, рестарт оператора фазу не прерывает. `targetGeneration == 0` (объект старше поля) → `Collecting`.
- Готовность — по логике `kubectl rollout status` относительно `targetGeneration`: `observedGeneration ≥ targetGeneration`; нет `Progressing=ProgressDeadlineExceeded`; `updatedReplicas ≥ replicas`; нет старых реплик; `availableReplicas ≥ updatedReplicas`. При готовом статусе дополнительно ищутся упавшие поды ReplicaSet Deployment.
- Готово → `Resolved`, `resolvedAt = completedAt = now`, `result: Resolved`. Не готово → `RequeueAfter 5s`; в фазе дольше `verifyTimeout` → `Failed(VerifyTimeout)`.
- Удалённая политика не переводит инцидент в `Failed`: используется `verifyTimeout` по умолчанию (5 мин), правка уже применена.
- Вариант 3: `Watches(&appsv1.Deployment{}, EnqueueRequestsFromMapFunc(...))` ставит в очередь инциденты в `Verifying` с меткой Deployment; опрос — страховка.

## Последствия

- Конец rollout замечается по событию informer за доли секунды (прогон в kind 17 декабря).
- Обработчик вызывается на каждое изменение любого Deployment; цена — `List` из кэша по namespace и метке.
- Под в `CrashLoopBackOff` может оказаться Running и Ready в момент проверки — инцидент закроется преждевременно. Окно стабильности («готово N секунд подряд») отложено: оно добавляет N к MTTR и должно войти в методику.
- Откат при `VerifyTimeout` не реализован.
- Вариант 2 неприменим: Incident не владеет Deployment. Вариант 4 не нужен, пока детектор ставит метку.

# 0007. `Incident` без ownerReference на Deployment

- Статус: принято
- Дата: 2026-12-30 (предложено 2026-11-22)

## Контекст

`Incident` относится к одному Deployment. Если повесить на него ownerReference на Deployment, garbage collector удалит инциденты вместе с Deployment.

Рассмотренные варианты:

1. Controller ownerReference (`SetControllerReference`): кластер чище, но история инцидентов удалённых Deployment теряется, а она нужна для расчёта MTTR в экспериментах. Кроме того, `controller: true` означает, что инцидентом управляет Deployment, а им управляет `IncidentReconciler`.
2. Non-controller ownerReference (`SetOwnerReference`): то же удаление через GC, без семантики «контроллер».
3. Без ownerReference: история сохраняется, удалённый Deployment обрабатывает `IncidentReconciler`.

## Решение

Вариант 3.

- Детектор создаёт `Incident` без ownerReference; связь с Deployment — `spec.targetRef` и метка `target` (ADR 0003).
- Если Deployment удалён, фаза, которая его читает, переводит инцидент в `Failed(TargetNotFound)`.

## Последствия

- История инцидентов переживает удаление Deployment.
- Закрытые инциденты накапливаются: автоматической очистки нет, удаляются вручную. Очистка по TTL после закрытия отложена.
- Связь — по имени, а не по UID: пересозданный Deployment с тем же именем наследует историю прежнего, в том числе cooldown.
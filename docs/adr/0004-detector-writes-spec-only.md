# 0004. Детектор пишет только spec `Incident`

- Статус: принято
- Дата: 2026-11-20

## Контекст

С `Incident` работают два контроллера: детектор (`PodReconciler`) создаёт инцидент, `IncidentReconciler` ведёт его по фазам. Если оба пишут status, возможны конфликты `resourceVersion` и неясно, кто отвечает за переход.

## Решение

- `PodReconciler` создаёт `Incident` и заполняет только spec: `targetRef`, `policyRef`, `reason`, `detectedAt`.
- Status (включая `phase: Detected`) пишет только `IncidentReconciler`.
- Spec после создания неизменяем (CEL `self == oldSelf`), кроме `approval`.

## Последствия

- У каждого контроллера своя зона записи, нет гонок за status.
- Новый инцидент имеет пустую фазу до первого reconcile `IncidentReconciler`; дедупликация (ADR 0003) считает пустую фазу активной.
- Права детектора на `incidents`: `get; list; watch; create`, без `update` и `patch`.

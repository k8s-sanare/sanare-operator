# Architecture Decision Records

| № | Решение | Статус |
| --- | --- | --- |
| [0001](0001-target-selector-template-labels.md) | `targetSelector` сопоставляется с метками шаблона подов | принято |
| [0002](0002-policy-conflict-oldest-wins.md) | При нескольких политиках побеждает самая старая | принято |
| [0003](0003-incident-naming-and-dedup.md) | Имя `Incident` и дедупликация через `APIReader` | принято |
| [0004](0004-detector-writes-spec-only.md) | Детектор пишет только spec `Incident` | принято |
| [0005](0005-level-triggered-detector.md) | Детектор фильтрует по состоянию, а не по переходу | принято |
| [0006](0006-sanitizer-sidecar-in-memory-mapping.md) | Санитайзер — sidecar, маппинг только в памяти, fail-closed | заменено [0008](0008-sanitizer-sessions-in-logveil.md) |
| [0007](0007-incident-owner-reference.md) | `Incident` без ownerReference на Deployment | принято |
| [0008](0008-sanitizer-sessions-in-logveil.md) | Сессии обезличивания в LogVeil, fail-closed | принято |
| [0009](0009-phase-conditions-result.md) | Фаза — для автомата, conditions — для причин, `result` — для исходов | принято |
| [0010](0010-applying-fix.md) | Применение правки: повторная проверка, JSON Patch, dry-run, `Update` | принято |
| [0011](0011-verifying.md) | Проверка результата по status и кластеру, `Watches` на Deployment | принято |
| [0012](0012-incident-events.md) | Events об исходе — после записи статуса | принято |
| [0013](0013-mttr-timestamps-microtime.md) | Метки времени MTTR в `MicroTime` | принято, не реализовано |

Формат: контекст → решение → последствия. В принятых записях меняется только строка статуса; изменённое решение — новая запись со ссылкой на прежнюю.
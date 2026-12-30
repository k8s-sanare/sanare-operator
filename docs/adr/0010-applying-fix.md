# 0010. Применение правки: повторная проверка, локальный JSON Patch, dry-run и `Update`

- Статус: принято
- Дата: 2026-12-17

## Контекст

Правку формирует недоверенный анализатор (ADR 0008). Между анализом и применением проходит время: пользователь может сузить `allowedPaths` или переключить `mode`, кто-то другой может изменить Deployment, сессия LogVeil может истечь. После `Restore` правка содержит восстановленные значения, которые нельзя записывать в status, Events и логи. Сообщения API-сервера об ошибках валидации (`Invalid`) цитируют значения полей.

Рассмотренные варианты применения:

1. Server-Side Apply со своим field manager.
2. `Patch` с JSON Patch на стороне сервера.
3. JSON Patch локально к живому объекту, затем `Update` с `DryRunAll` и `Update` с `resourceVersion` из `Get`.

## Решение

Вариант 3. Фаза `Applying` за один Reconcile:

1. Нет контекста или правки в `ContextStore` → `Collecting`.
2. Политика читается заново: `mode` не `Auto` → `Failed(ModeNotSupported)`.
3. Повторная `analyzer.ValidateProposal` с `allowedPaths` текущей политики.
4. `Restore` по одному элементу на операцию, `ValidateRestoreResponse`; реакция на ошибки — по ADR 0008, `unknown_tokens` → `Failed(UnknownTokens)`; недоступность — повтор через 15 с, дольше 5 минут → `Failed(SanitizerUnavailable)`.
5. Патч собирается через `encoding/json` и применяется локально (`github.com/evanphx/json-patch/v5`).
6. Сравнение spec, затем generation (`IncidentContext.TargetGeneration` фиксируется в `Collecting`):
   - spec совпадает, generation сдвинут — правка применена на прошлом проходе → `Verifying`;
   - spec совпадает, generation прежний — правка ничего не меняет → `Failed(InvalidProposal)`;
   - spec отличается, generation сдвинут — Deployment изменён извне → `Collecting`.
7. `Update` с `DryRunAll`, затем `Update`. `Conflict` → повтор через 1 с; `Invalid`, `BadRequest`, `Forbidden`, `RequestEntityTooLarge` → `Failed(PatchRejected)`; прочие ошибки возвращаются.
8. `status.targetGeneration` = generation после записи; Event `RemediationApplied` (ADR 0012).

## Последствия

- Три уровня проверки до записи: правила оператора, санитайзер, API-сервер с admission.
- Фаза идемпотентна: сбой записи статуса после `Update` не приводит ко второй записи в Deployment.
- Не закрыто: рестарт оператора между `Update` и записью статуса теряет контекст, инцидент возвращается в `Collecting`. Если поды к этому моменту восстановились, он завершится `Failed(NoFailingPods)`, хотя правка сработала; в экспериментах с рестартом это занижает долю исправленных.
- Чужие изменения не затираются: сдвиг generation и `Conflict` останавливают применение.
- Восстановленные значения существуют только в локальных переменных обработчика; из ошибок API-сервера в status и логи попадают только reason и code.
- `Update` заменяет объект целиком и не фиксирует владельца полей. Допустимо, пока оператор не делит Deployment с GitOps-системами; SSA (вариант 1) — на этапе надёжности.
- Вариант 2 отвергнут: нельзя гарантировать, что применяется ровно то, что прошло dry-run, а ошибки пути приходят с текстом пути.
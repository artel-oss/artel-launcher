# UI References (ArtCraft Launcher)

Сохранены как визуальные ориентиры в `docs/references/`.

## Скриншоты
- `01-modal-overview.jpg` — модалка продукта, вкладка `Overview`.
- `02-modal-gallery.jpg` — модалка продукта, вкладка `Gallery`.
- `03-modal-release-notes.png` — лента всех релизов подряд (`v0.24.6`, `v0.24.5`...).
- `04-modal-manage.png` — действия `Manage` (`Choose version`, `Pin to top`, `Hide App`).
- `05-view-list.png` — табличный вид списка приложений.
- `06-grid-small.png` / `07-grid-medium.png` / `08-grid-large.png` — размеры иконок карточек.
- `09-settings-general.png` — настройки: язык, трей, автозапуск, папки `Program folder` / `Config & logs`.
- `10-settings-updates.png` — настройки обновлений: частота проверки, канал `Stable`/`Beta`, self-update лаунчера.
- `11-settings-appearance.png` — тема (`System`/`Dark`/`Light`), плотность, размер текста/иконок, логотип, кастомные иконки.

## Приоритет для Artel Launcher
### Брать (по мере роста экосистемы)
1. **Лента всех релизов** в `Release notes` (`03`) вместо одной выбранной версии.
2. **Настройки `Storage / Folders`** (`09`): пути `apps/`, `state.json`, кнопки `Open folder` / `Open config` / `Open logs`.
3. **Настройки `Updates`** (`10`): автопроверка, self-update лаунчера (`Check now`), канал `Stable`/`Beta` (если появятся prerelease).
4. **Трей + автозапуск** (`09`): полезно, если лаунчер управляет фоновыми web-серверами (`VodianoyBase`).
5. **Переключатель `Grid / List`** (`05`): актуален, когда приложений станет 6+.
6. **`Pin to top` / `Hide App`** (`04`): дёшево реализовать поверх `state.json`.

### Не брать (оверхед для MVP)
- `Fonts` и `Community` (вне домена).
- `Gallery` (`02`): требует хостинга и поддержки скриншотов в каждом репо.
- `Logo picker`, `Custom app icons`, `ThemeCraft`, `Live preview`, `Text size` (`11`): косметика, ноль влияния на установку/обновление.
- `Simultaneous downloads` и `Ask for permission once` (`10`): не нужны при 3–5 продуктах.

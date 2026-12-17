# Use Cases Index

Single entry point for the Institute operating modes. Each folder
holds the use cases for its mode.

## Modes

- [training/](training/) - Illuminati Mission Control executable only.
- [power_training/](power_training/) - Illuminati Mission Control executable only.
- [farming/book-3.md](farming/book-3.md) - disabled in the extension; first event use case.
- [boss_raid/](boss_raid/) - Illuminati Mission Control executable only.
- [arena/](arena/) - Illuminati Mission Control executable only.
- [guild/](guild/) - Illuminati Mission Control executable only.
- [party/](party/) - Illuminati Mission Control executable only.
- [defense/](defense/) - disabled in the extension.
- [recovery/](recovery/) - disabled in the extension.
- [mission/](mission/) - only mode enabled in the extension; balanced default.

## Registry

| Mode | Session cap | Interval | Behavior |
|---|---:|---:|---|
| Training | disabled | disabled | Illuminati Mission Control executable only |
| Power Training | disabled | disabled | Illuminati Mission Control executable only |
| Farming | disabled | disabled | disabled in the extension |
| Boss Raid | disabled | disabled | Illuminati Mission Control executable only |
| Arena | disabled | disabled | Illuminati Mission Control executable only |
| Guild | disabled | disabled | Illuminati Mission Control executable only |
| Party | disabled | disabled | Illuminati Mission Control executable only |
| Defense | disabled | disabled | disabled in the extension |
| Recovery | disabled | disabled | disabled in the extension |
| Mission | 60 | 0ms | balanced default |

Mission is the only mode enabled in the extension. Training, Power Training, Boss Raid, Arena, Guild, Party: Illuminati Mission Control executable only. Farming, Defense, and Recovery are disabled in the extension; any saved or requested mode falls back to Mission. No mode bypasses verdict, lockdown, exercise or kill switch.

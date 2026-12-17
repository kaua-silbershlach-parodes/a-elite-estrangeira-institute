# Use Cases Index

Single entry point for the Institute operating modes. Each folder
holds the use cases for its mode.

## Modes

- [training/](training/) - Illuminati Mission Control executable only.
- [power_training/](power_training/) - Illuminati Mission Control executable only.
- [farming/](farming/) - verified value and Budget exactness. Latest: [book-3.md](farming/book-3.md).
- [boss_raid/](boss_raid/) - Illuminati Mission Control executable only.
- [arena/](arena/) - Illuminati Mission Control executable only.
- [guild/](guild/) - Illuminati Mission Control executable only.
- [party/](party/) - Illuminati Mission Control executable only.
- [defense/](defense/) - hardening first, strict KPI.
- [recovery/](recovery/) - repair and resume only, no new scope.
- [mission/](mission/) - balanced default.

## Registry

| Mode | Session cap | Interval | Behavior |
|---|---:|---:|---|
| Training | disabled | disabled | Illuminati Mission Control executable only |
| Power Training | disabled | disabled | Illuminati Mission Control executable only |
| Farming | 60 | 1200ms | verified value and Budget exactness |
| Boss Raid | disabled | disabled | Illuminati Mission Control executable only |
| Arena | disabled | disabled | Illuminati Mission Control executable only |
| Guild | disabled | disabled | Illuminati Mission Control executable only |
| Party | disabled | disabled | Illuminati Mission Control executable only |
| Defense | 20 | 5000ms | hardening first, strict KPI |
| Recovery | 10 | 3000ms | repair and resume only, no new scope |
| Mission | 60 | 1200ms | balanced default |

Training, Power Training, Boss Raid, Arena, Guild, Party: Illuminati Mission Control executable only. Farming, Defense, Recovery, and Mission enabled; disabled falls back to Mission. No mode bypasses verdict, lockdown, exercise or kill switch.

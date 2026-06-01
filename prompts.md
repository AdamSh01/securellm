                    ┌─────────────────┐
                   │  Claude web     │  (architect — me)
                   │  locks types,   │
                   │  reviews loops  │
                   └────────┬────────┘
                            │
            ┌───────────────┴───────────────┐
            ▼                               ▼
   ┌────────────────┐              ┌────────────────┐
   │ Claude Code A  │              │ Claude Code B  │
   │ security/*     │              │ everything else│
   │ tests/security │              │ tests/integ    │
   └───────┬────────┘              └───────┬────────┘
           │                               │
           └──────────────┬────────────────┘
                          ▼
                  ┌───────────────┐
                  │     Adam      │  ← only inter-agent bus
                  │  (the bus)    │
                  └───────┬───────┘
                          │
                          ▼
                  ┌───────────────┐
                  │   ChatGPT     │  (adversarial reviewer)
                  │   read-only,  │
                  │  never writes │
                  │ production    │
                  └───────────────┘
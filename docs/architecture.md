# THRESH Core architecture

```mermaid
flowchart TD
 A[Office browser] --> B[FastAPI boundary]
 B --> C[Session + demo device + office CIDR]
 C --> D[Role and record policy]
 D --> E[CRM students and timeline]
 D --> F[Masked contact response]
 D --> G[Simulated Relay]
 D --> H[Trace audit chain]
 E --> I[(SQLite demo database)]
 F --> I
 H --> I
```

Seven channel labels feed the same event schema in this milestone. External integrations and production identity are not implemented.

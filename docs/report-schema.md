# JSON Audit Report Schema Specification (v1.0) — Password Security Analyzer

> **Purpose:** Formal schema documentation for the downloadable JSON security audit report (`F13`).

---

## 1. Privacy Guarantees

The JSON Audit Report is generated **100% locally** in client JavaScript RAM.

### ABSOLUTE EXCLUSION LIST:
The report JSON **NEVER** contains:
- Plaintext password input
- Full 40-character SHA-1 hash
- Remaining 35-character SHA-1 hash suffix
- Target username or personal context strings
- Raw password input values or keypress events

---

## 2. JSON Schema Specification (v1.0)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "PasswordSecurityAuditReport",
  "type": "object",
  "required": [
    "schemaVersion",
    "generatedAt",
    "analysis",
    "breachCheck",
    "crackTimeEstimate",
    "metadata"
  ],
  "properties": {
    "schemaVersion": { "type": "string", "enum": ["1.0"] },
    "generatedAt": { "type": "string", "format": "date-time" },
    "analysis": {
      "type": "object",
      "required": ["score", "rating", "entropy", "composition", "patterns", "recommendations"],
      "properties": {
        "score": { "type": "integer", "minimum": 0, "maximum": 100 },
        "rating": { "type": "string" },
        "entropy": {
          "type": "object",
          "properties": {
            "theoreticalBits": { "type": "number" },
            "adjustedBits": { "type": "number" },
            "poolSize": { "type": "integer" },
            "isEstimated": { "type": "boolean" }
          }
        },
        "composition": {
          "type": "object",
          "properties": {
            "length": { "type": "integer" },
            "classCount": { "type": "integer" },
            "uniqueCount": { "type": "integer" },
            "uniqueRatio": { "type": "number" },
            "characterClasses": {
              "type": "object",
              "properties": {
                "lowercase": { "type": "boolean" },
                "uppercase": { "type": "boolean" },
                "digits": { "type": "boolean" },
                "symbols": { "type": "boolean" },
                "whitespace": { "type": "boolean" },
                "unicode": { "type": "boolean" }
              }
            }
          }
        },
        "patterns": {
          "type": "array",
          "items": {
            "type": "object",
            "properties": {
              "type": { "type": "string" },
              "severity": { "type": "string" },
              "description": { "type": "string" }
            }
          }
        },
        "recommendations": {
          "type": "array",
          "items": {
            "type": "object",
            "properties": {
              "priority": { "type": "string" },
              "message": { "type": "string" }
            }
          }
        }
      }
    },
    "breachCheck": {
      "type": "object",
      "properties": {
        "status": { "type": "string" },
        "count": { "type": "integer" }
      }
    },
    "crackTimeEstimate": {
      "type": "object",
      "properties": {
        "formattedDisplay": { "type": "string" },
        "estimatedSeconds": { "type": "number" },
        "guessesPerSecond": { "type": "number" },
        "disclaimer": { "type": "string" }
      }
    },
    "metadata": {
      "type": "object",
      "properties": {
        "generator": { "type": "string" },
        "privacyAssurance": { "type": "string" }
      }
    }
  }
}
```

---

## 3. Sample Report Output

```json
{
  "schemaVersion": "1.0",
  "generatedAt": "2026-08-19T10:45:00.000Z",
  "analysis": {
    "score": 75,
    "rating": "Strong",
    "entropy": {
      "theoreticalBits": 78.4,
      "adjustedBits": 74.2,
      "poolSize": 94,
      "isEstimated": false
    },
    "composition": {
      "length": 16,
      "classCount": 4,
      "uniqueCount": 14,
      "uniqueRatio": 0.875,
      "characterClasses": {
        "lowercase": true,
        "uppercase": true,
        "digits": true,
        "symbols": true,
        "whitespace": false,
        "unicode": false
      }
    },
    "patterns": [],
    "recommendations": [
      {
        "priority": "low",
        "message": "Consider using a passphrase for long and memorable passwords."
      }
    ]
  },
  "breachCheck": {
    "status": "not_found",
    "count": 0
  },
  "crackTimeEstimate": {
    "formattedDisplay": "58 centuries",
    "estimatedSeconds": 184467440737,
    "guessesPerSecond": 10000000000,
    "disclaimer": "Based on ~74.2 bits of effective entropy..."
  },
  "metadata": {
    "generator": "Password Security Analyzer v0.4.0 (Phase 4)",
    "privacyAssurance": "This report contains security metrics only. Plaintext passwords are never stored or included in reports."
  }
}
```

---

*End of Report Schema document.*

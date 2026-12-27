# THRESH — Security Note

THRESH is a security-first admissions CRM prototype.

## Access control
Application-level office-network checks and registered device credentials protect access. Role-based access restricts counsellors to authorised student records.

## Data protection
Contact information is encrypted at rest and displayed masked. Bulk export is denied by the application. Sensitive operations are designed to be audited.

## Communication
Seven communication types share a central timeline. Outbound communication is simulated; no real messages are sent.

## Limitations
This is a demonstration prototype, not a production security deployment. Local network checks and device credentials are not equivalent to enterprise device attestation. Production deployment requires stronger identity controls, externally anchored audit integrity, real provider integrations and independent security assessment.

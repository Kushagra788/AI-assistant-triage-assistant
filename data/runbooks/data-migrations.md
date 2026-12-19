# Data migrations (orders-db, owner data-platform)

## Failed or destructive migration
Freeze further migrations. Snapshot the database immediately. Do NOT run the down-migration blindly: dropped columns are not restored by rollback. Recover via point-in-time restore into a side database, with DBA approval. See INC-1890.

## Customer impact assessment
Identify affected tables and customers, check whether reads are failing or returning empty data, and communicate scope to the incident commander.

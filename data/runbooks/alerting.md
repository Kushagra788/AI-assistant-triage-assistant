# Alerting hygiene

## Flapping alerts
If an alert fired and auto-resolved more than 5 times in 24 hours and the service metrics are healthy, treat it as noise: create a ticket to tune the threshold. Do not page. See INC-2150.

## Duplicate alerts
Alerts with the same fingerprint as an open incident should be linked to that incident rather than opening a new one.

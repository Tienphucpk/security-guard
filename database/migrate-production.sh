#!/bin/sh
set -eu

export PGPASSWORD="$(cat /run/secrets/database_password)"
: "${PGPASSWORD:?Database password is empty}"

# Apply only schema migrations. The lab seed and lab cleanup are opt-in operations.
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SELECT pg_advisory_xact_lock(74608623)" \
  -f /schema/schema/01_init.sql \
  -f /schema/migrations/02_add_alert_fields.sql \
  -f /schema/migrations/03_add_alert_updated_at.sql \
  -f /schema/migrations/04_create_user_sessions.sql \
  -f /schema/migrations/05_multi_website_enforcement.sql \
  -f /schema/migrations/06_external_website_integration.sql \
  -f /schema/migrations/07_adaptive_defense_evidence.sql

#!/bin/sh
set -eu

export PGPASSWORD="$(cat /run/secrets/database_password)"
: "${PGPASSWORD:?Database password is empty}"
export APP_DB_PASSWORD="$(cat /run/secrets/database_app_password)"
: "${APP_DB_PASSWORD:?Application database password is empty}"
[ "$APP_DB_USER" != "$PGUSER" ] || { echo "Database owner and application user must differ" >&2; exit 1; }

# Apply only schema migrations. The lab seed and lab cleanup are opt-in operations.
psql -X -v ON_ERROR_STOP=1 --single-transaction \
  -c "SELECT pg_advisory_xact_lock(74608623)" \
  -c "SET LOCAL security_guard.seed_demo = 'off'" \
  -f /schema/schema/01_init.sql \
  -f /schema/migrations/02_add_alert_fields.sql \
  -f /schema/migrations/03_add_alert_updated_at.sql \
  -f /schema/migrations/04_create_user_sessions.sql \
  -f /schema/migrations/05_multi_website_enforcement.sql \
  -f /schema/migrations/06_external_website_integration.sql \
  -f /schema/migrations/07_adaptive_defense_evidence.sql \
  -f /schema/grant-app-access.sql

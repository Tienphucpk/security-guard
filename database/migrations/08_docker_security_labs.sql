-- ==============================================================================
-- SECURITY GUARD - Migration 08: Real Docker Security Labs Registration
-- Integration of OWASP Juice Shop and DVWA
-- ==============================================================================

DO $$
BEGIN
    INSERT INTO monitored_websites (
        website_id,
        name,
        upstream_url,
        domain,
        integration_method,
        monitoring_mode,
        is_active,
        is_external,
        health_status,
        health_diagnostic,
        description
    ) VALUES 
        (
            'owasp_juice_shop',
            'OWASP Juice Shop',
            'http://127.0.0.1:4101',
            'localhost:4101',
            'REVERSE_PROXY',
            'MONITOR_ONLY',
            TRUE,
            FALSE,
            'HEALTHY',
            'Connected to local Docker container on port 4101',
            'Modern vulnerable web application (Node.js/Angular/SQLite) for testing SQLi, XSS, Brute Force, and abnormal HTTP requests'
        ),
        (
            'dvwa',
            'Damn Vulnerable Web Application (DVWA)',
            'http://127.0.0.1:4102',
            'localhost:4102',
            'REVERSE_PROXY',
            'MONITOR_ONLY',
            TRUE,
            FALSE,
            'HEALTHY',
            'Connected to local Docker container on port 4102',
            'Classic PHP/MySQL security testing target for Brute Force, SQL Injection, XSS, and abnormal HTTP requests'
        )
    ON CONFLICT (website_id) DO UPDATE SET
        name = EXCLUDED.name,
        upstream_url = EXCLUDED.upstream_url,
        domain = EXCLUDED.domain,
        integration_method = EXCLUDED.integration_method,
        description = EXCLUDED.description,
        is_active = TRUE,
        updated_at = CURRENT_TIMESTAMP;

    -- Remove unrelated lab entries if present
    DELETE FROM monitored_websites
    WHERE website_id IN ('owasp_webgoat', 'owasp_webwolf', 'nopcommerce_benchmark', 'enforce_lab', 'site_demo_node', 'site_demo_python');

END $$;

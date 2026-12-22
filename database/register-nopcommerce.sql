INSERT INTO monitored_websites (
    website_id, name, domain, upstream_url, integration_method,
    monitoring_mode, is_active, is_external, description
)
VALUES (
    'nopcommerce_benchmark', 'nopCommerce Benchmark', 'nopcommerce.localhost',
    'http://nopcommerce:80', 'REVERSE_PROXY', 'MONITOR_ONLY', TRUE, FALSE,
    'Isolated nopCommerce benchmark using sample products'
)
ON CONFLICT (website_id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM monitored_websites
        WHERE website_id = 'nopcommerce_benchmark'
          AND domain = 'nopcommerce.localhost'
          AND upstream_url = 'http://nopcommerce:80'
          AND integration_method = 'REVERSE_PROXY'
          AND monitoring_mode = 'MONITOR_ONLY'
          AND is_active
          AND NOT is_external
    ) THEN
        RAISE EXCEPTION 'The reserved nopCommerce benchmark registry entry conflicts with existing settings';
    END IF;
END $$;

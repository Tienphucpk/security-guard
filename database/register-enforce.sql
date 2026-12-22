DO $$
DECLARE lab record;
BEGIN
    FOR lab IN SELECT * FROM (VALUES
        ('juice_kali_lab', 'Juice Shop Lab', 'juice.test', 'http://juice-origin:3000'),
        ('dvwa_kali_lab', 'DVWA Lab', 'dvwa.test', 'http://dvwa-origin:80')
    ) AS labs(site_id, site_name, host, origin)
    LOOP
        INSERT INTO monitored_websites
            (website_id, name, domain, upstream_url, integration_method, monitoring_mode, is_active, is_external)
        VALUES (lab.site_id, lab.site_name, lab.host, lab.origin, 'REVERSE_PROXY', 'ENFORCE', TRUE, FALSE)
        ON CONFLICT (website_id) DO NOTHING;
        IF NOT EXISTS (SELECT FROM monitored_websites WHERE website_id = lab.site_id
            AND domain = lab.host AND upstream_url = lab.origin AND integration_method = 'REVERSE_PROXY'
            AND monitoring_mode IN ('ENFORCE', 'MONITOR_ONLY') AND is_active AND NOT is_external) THEN
            RAISE EXCEPTION 'Conflicting lab registration: %', lab.site_id;
        END IF;
    END LOOP;
END $$;

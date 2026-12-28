-- ============================================================================
-- deploy_multi_tenant_rls.sql
-- Multi-tenant Row Level Security (RLS) policies and tenant column addition
-- ============================================================================
-- ⚠️ SUPERSEDED — DO NOT RUN against a database bootstrapped from schema.sql.
--
-- migration/schema.sql is the authoritative schema: it already adds tenant_id,
-- FORCE ROW LEVEL SECURITY, and per-verb policies resolving the tenant via
-- current_setting('app.current_tenant_id', true) inline. This legacy variant
-- references app.current_tenant_id() and has_role() — functions that exist
-- nowhere in the schema — so its CREATE POLICY statements would error as-is
-- (and its policy names collide with schema.sql's). Retained for historical
-- reference only; use schema.sql. If you must migrate a legacy database that
-- predates schema.sql, replace the policy definitions below with the
-- schema.sql equivalents before running.
-- ============================================================================

-- Add tenant_id column to documents table if not already present
-- This column enables per-tenant data isolation at the SQL level
ALTER TABLE documents ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(128) NOT NULL DEFAULT 'default';

-- Create index on tenant_id for efficient tenant-scoped queries
CREATE INDEX IF NOT EXISTS idx_documents_tenant_id
ON documents (tenant_id);

-- Enable RLS on documents table
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;

-- RLS policy: users can only access documents matching their current tenant
CREATE POLICY tenant_isolation_policy ON documents
USING (app.current_tenant_id() = tenant_id);

-- Policy for administrative access (admin can see all tenants)
CREATE POLICY admin_bypass_policy ON documents
USING (has_role('admin'));

-- Policy for authenticated users to view their own tenant's documents
CREATE POLICY authenticated_view_policy ON documents
USING (has_role('authenticated'));

-- Set default tenant for new documents via trigger
CREATE OR REPLACE FUNCTION set_default_tenant()
RETURNS TRIGGER AS $$
BEGIN
    NEW.tenant_id = COALESCE(NEW.tenant_id, current_setting('app.current_tenant_id', true, 'postgresql'));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply default tenant on insert (fire on insert only)
CREATE TRIGGER set_default_tenant_trigger
BEFORE INSERT ON documents
FOR EACH ROW EXECUTE FUNCTION set_default_tenant();

-- Comment describing the RLS setup
COMMENT ON POLICY tenant_isolation_policy ON documents IS 'Restricts document access to the current tenant context';
COMMENT ON POLICY admin_bypass_policy ON documents IS 'Allows admin role to bypass tenant isolation';
COMMENT ON TRIGGER set_default_tenant_trigger ON documents IS 'Sets the default tenant_id on insert if not provided';
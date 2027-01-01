-- SPDX-License-Identifier: AGPL-3.0-only
-- Execute with search_path=pg_catalog. No user rows or ACL secrets are read.
relations AS (
 SELECT c.oid,c.relname,c.relkind,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity,c.relacl,c.relowner
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='issuance_service' AND c.relname ~ (SELECT relation_pattern FROM scope)
 AND c.relkind IN ('r','p','v','m','f','S')
), tables AS (
 SELECT jsonb_agg(jsonb_build_object('name',relname,'kind',relkind,'persistence',relpersistence,
  'rls',relrowsecurity,'force_rls',relforcerowsecurity,
  'public_privileges',EXISTS(SELECT 1 FROM aclexplode(coalesce(relacl,acldefault('r',relowner))) acl WHERE acl.grantee=0))
  ORDER BY relname COLLATE "C") AS value FROM relations
), column_constraints AS (
 -- PG18 records NOT NULL twice. Match only the exact local constraints created by
 -- the owner migrations. Leave all other rows visible to the catalog comparison.
 SELECT c.oid,c.conrelid,a.attnum
 FROM relations r JOIN pg_constraint c ON c.conrelid=r.oid
 JOIN pg_attribute a ON a.attrelid=r.oid AND c.conkey=ARRAY[a.attnum]
 WHERE current_setting('server_version_num')::int >= 180000 AND c.contype='n'
 AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull
 AND c.conname::text=r.relname::text || '_' || a.attname::text || '_not_null'
 AND c.convalidated AND (to_jsonb(c)->>'conenforced')::boolean
 AND c.conislocal AND c.coninhcount=0 AND NOT c.connoinherit
 AND NOT c.condeferrable AND NOT c.condeferred
), columns AS (
 SELECT jsonb_agg(jsonb_build_object('table',r.relname,'name',a.attname,'type',format_type(a.atttypid,a.atttypmod),
  'not_null',CASE WHEN current_setting('server_version_num')::int < 180000 OR NOT a.attnotnull
    OR EXISTS (SELECT 1 FROM column_constraints n WHERE n.conrelid=r.oid AND n.attnum=a.attnum)
    THEN a.attnotnull END,'default',pg_get_expr(d.adbin,d.adrelid),'identity',a.attidentity,'generated',a.attgenerated,
  'public_privileges',EXISTS(SELECT 1 FROM aclexplode(a.attacl) acl WHERE acl.grantee=0))
  || CASE WHEN (SELECT check_collation FROM scope) THEN jsonb_build_object(
   'collation',CASE WHEN co.oid IS NULL THEN NULL ELSE jsonb_build_object(
   'schema',cn.nspname,'name',co.collname,'provider',co.collprovider,'deterministic',co.collisdeterministic,
   'encoding',co.collencoding,'collate',co.collcollate,'ctype',co.collctype,
   'icu_locale',to_jsonb(co)->>'colliculocale','locale',to_jsonb(co)->>'colllocale',
   'version',co.collversion,'actual_version',CASE WHEN co.collprovider<>'d' THEN pg_collation_actual_version(co.oid) ELSE NULL END) END)
   ELSE '{}'::jsonb END
  ORDER BY r.relname COLLATE "C",a.attnum) AS value
 FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid
 LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 LEFT JOIN pg_collation co ON co.oid=a.attcollation
 LEFT JOIN pg_namespace cn ON cn.oid=co.collnamespace
 WHERE a.attnum>0 AND NOT a.attisdropped
), constraints AS (
 SELECT jsonb_agg(jsonb_build_object('table',r.relname,'name',c.conname,'kind',c.contype,
  'validated',c.convalidated,'deferrable',c.condeferrable,'deferred',c.condeferred,'definition',pg_get_constraintdef(c.oid))
  ORDER BY r.relname COLLATE "C",c.conname COLLATE "C") AS value
 FROM relations r JOIN pg_constraint c ON c.conrelid=r.oid
 WHERE NOT EXISTS (SELECT 1 FROM column_constraints n WHERE n.oid=c.oid)
), indexes AS (
 SELECT jsonb_agg(jsonb_build_object('table',r.relname,'name',c.relname,'unique',x.indisunique,
  'valid',x.indisvalid,'ready',x.indisready,'primary',x.indisprimary,'definition',pg_get_indexdef(c.oid))
  ORDER BY r.relname COLLATE "C",c.relname COLLATE "C") AS value
 FROM relations r JOIN pg_index x ON x.indrelid=r.oid JOIN pg_class c ON c.oid=x.indexrelid
), functions AS (
 SELECT jsonb_agg(jsonb_build_object('name',p.proname,'arguments',pg_get_function_arguments(p.oid),
  'result',pg_get_function_result(p.oid),'language',l.lanname,'kind',p.prokind,'volatility',p.provolatile,
  'strict',p.proisstrict,'definer',p.prosecdef,'settings',p.proconfig,'returns_set',p.proretset,
  'body',replace(p.prosrc,E'\r\n',E'\n'),
  'public_privileges',EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl WHERE acl.grantee=0))
  ORDER BY p.proname COLLATE "C",p.oid::regprocedure::text COLLATE "C") AS value
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
 WHERE n.nspname='issuance_service' AND (p.proname ~ (SELECT function_pattern FROM scope)
  OR p.proname IN (SELECT unnest(extra_functions) FROM scope))
), internal_triggers AS (
 SELECT jsonb_agg(jsonb_build_object('table',r.relname,'constraint',c.conname,
  'function',t.tgfoid::regprocedure::text,'type',t.tgtype,'enabled',t.tgenabled,
  'referenced_relation',t.tgconstrrelid::regclass::text,'deferrable',t.tgdeferrable,
  'initially_deferred',t.tginitdeferred,'attributes',t.tgattr::text,
  'qualifier',pg_get_expr(t.tgqual,t.tgrelid),'arguments',encode(t.tgargs,'hex'))
  ORDER BY r.relname COLLATE "C",c.conname COLLATE "C",t.tgtype,t.tgfoid::regprocedure::text COLLATE "C") AS value
 FROM relations r JOIN pg_trigger t ON t.tgrelid=r.oid
 LEFT JOIN pg_constraint c ON c.oid=t.tgconstraint WHERE t.tgisinternal
), rules AS (
 SELECT jsonb_agg(jsonb_build_object('table',r.relname,'name',w.rulename,
  'enabled',w.ev_enabled,'definition',pg_get_ruledef(w.oid))
  ORDER BY r.relname COLLATE "C",w.rulename COLLATE "C") AS value
 FROM relations r JOIN pg_rewrite w ON w.ev_class=r.oid
), triggers AS (
 SELECT jsonb_agg(jsonb_build_object('table',r.relname,'name',t.tgname,'enabled',t.tgenabled,
  'definition',pg_get_triggerdef(t.oid),'arguments',encode(t.tgargs,'hex'))
  ORDER BY r.relname COLLATE "C",t.tgname COLLATE "C") AS value
 FROM relations r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
)
SELECT jsonb_build_object('tables',coalesce(tables.value,'[]'::jsonb),'columns',coalesce(columns.value,'[]'::jsonb),
 'constraints',coalesce(constraints.value,'[]'::jsonb),'indexes',coalesce(indexes.value,'[]'::jsonb),
 'functions',coalesce(functions.value,'[]'::jsonb),'triggers',coalesce(triggers.value,'[]'::jsonb),
 'internal_triggers',coalesce(internal_triggers.value,'[]'::jsonb),'rules',coalesce(rules.value,'[]'::jsonb))
FROM tables,columns,constraints,indexes,functions,triggers,internal_triggers,rules;

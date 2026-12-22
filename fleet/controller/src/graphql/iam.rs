// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

//! GraphQL IAM surface used by controller-web.
//!
//! Lets an authenticated operator inspect themselves (`me`), enumerate
//! operators/roles, and edit role/scope bindings on operators and tokens.
//! All resolvers here are guarded with `iam:read`, `iam:write`, or
//! `iam:delete`; the wiring lives in `graphql::schema`. The actual data
//! access goes through [`OperatorStore`] and [`RbacStore`] — this module
//! is GraphQL plumbing only.

use async_graphql::{Context, InputObject, Result, SimpleObject, ID};
use chrono::{DateTime, TimeZone, Utc};
use std::sync::Arc;

use crate::{
    graphql::api_tokens::ApiTokenOutput,
    operators::OperatorStore,
    rbac::{Principal, RbacStore, RoleRow},
};

// ── Output types ────────────────────────────────────────────────────────────

#[derive(SimpleObject, Clone)]
pub struct RoleOutput {
    pub id: ID,
    pub name: String,
    pub description: Option<String>,
    pub built_in: bool,
    pub permissions: Vec<String>,
}

#[derive(SimpleObject, Clone)]
pub struct OperatorOutput {
    pub id: ID,
    pub username: String,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub disabled_at: Option<DateTime<Utc>>,
    pub roles: Vec<RoleSummary>,
}

/// Lightweight role view used inside operator/token listings, without the
/// full permission set — saves a query per row.
#[derive(SimpleObject, Clone)]
pub struct RoleSummary {
    pub id: ID,
    pub name: String,
    pub built_in: bool,
}

#[derive(SimpleObject, Clone)]
pub struct TokenScopeOutput {
    /// `"node_id"` or `"node_label"`.
    pub scope_type: String,
    pub scope_value: String,
}

#[derive(InputObject, Clone)]
pub struct TokenScopeInput {
    pub scope_type: String,
    pub scope_value: String,
}

/// The authenticated caller's view of themselves. `operator` is None for
/// static (non-session) tokens.
#[derive(SimpleObject, Clone)]
pub struct MeOutput {
    pub token_id: ID,
    pub tenant_id: ID,
    pub operator: Option<OperatorOutput>,
    pub permissions: Vec<String>,
    pub scopes: Vec<TokenScopeOutput>,
}

fn ts(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().unwrap_or_else(Utc::now)
}

fn ts_opt(secs: Option<i64>) -> Option<DateTime<Utc>> {
    secs.and_then(|s| Utc.timestamp_opt(s, 0).single())
}

fn parse_id(id: &ID, label: &str) -> Result<i64> {
    id.0.parse::<i64>()
        .map_err(|e| async_graphql::Error::new(format!("Invalid {label} id: {e}")))
}

fn role_summary(r: &RoleRow) -> RoleSummary {
    RoleSummary {
        id: ID(r.id.to_string()),
        name: r.name.clone(),
        built_in: r.built_in,
    }
}

async fn build_operator_output(
    rbac: &RbacStore,
    op: crate::operators::Operator,
) -> Result<OperatorOutput> {
    let roles = rbac
        .roles_for_operator(op.id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    Ok(OperatorOutput {
        id: ID(op.id.to_string()),
        username: op.username,
        created_at: ts(op.created_at),
        last_login_at: ts_opt(op.last_login_at),
        disabled_at: ts_opt(op.disabled_at),
        roles: roles.iter().map(role_summary).collect(),
    })
}

fn now_s() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ── Query resolvers ─────────────────────────────────────────────────────────

pub async fn resolve_me(ctx: &Context<'_>) -> Result<MeOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;

    let operator = if let Some(op_id) = principal.operator_id {
        let op = ops
            .find_by_id(op_id)
            .await
            .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
            .ok_or_else(|| async_graphql::Error::new("operator vanished"))?;
        Some(build_operator_output(rbac, op).await?)
    } else {
        None
    };

    let scopes = rbac
        .token_scope_pairs(principal.token_id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .into_iter()
        .map(|(t, v)| TokenScopeOutput {
            scope_type: t,
            scope_value: v,
        })
        .collect();

    let mut perms: Vec<String> = principal
        .permissions()
        .iter()
        .map(|p| format!("{}:{}", p.resource_str(), p.verb_str()))
        .collect();
    perms.sort();

    Ok(MeOutput {
        token_id: ID(principal.token_id.to_string()),
        tenant_id: ID(principal.tenant_id.to_string()),
        operator,
        permissions: perms,
        scopes,
    })
}

pub async fn resolve_operators(ctx: &Context<'_>) -> Result<Vec<OperatorOutput>> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let rows = ops
        .list()
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for op in rows {
        let member = rbac
            .operator_in_tenant(op.id, principal.tenant_id)
            .await
            .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
        if member {
            out.push(build_operator_output(rbac, op).await?);
        }
    }
    Ok(out)
}

pub async fn resolve_operator(ctx: &Context<'_>, id: ID) -> Result<Option<OperatorOutput>> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let oid = parse_id(&id, "operator")?;
    let member = rbac
        .operator_in_tenant(oid, principal.tenant_id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    if !member {
        return Ok(None);
    }
    let row = ops
        .find_by_id(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    match row {
        Some(op) => Ok(Some(build_operator_output(rbac, op).await?)),
        None => Ok(None),
    }
}

pub async fn resolve_roles(ctx: &Context<'_>) -> Result<Vec<RoleOutput>> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let rows = rbac
        .list_roles(principal.tenant_id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let perms = rbac
            .permissions_for_role(r.id)
            .await
            .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
        out.push(RoleOutput {
            id: ID(r.id.to_string()),
            name: r.name,
            description: r.description,
            built_in: r.built_in,
            permissions: perms,
        });
    }
    Ok(out)
}

/// Fail with "operator not found" unless operator `oid` belongs to the
/// caller's tenant (see [`RbacStore::operator_in_tenant`]). Operators are
/// global rows, so every resolver that targets one by id must gate on this —
/// otherwise an `iam:write` holder in one tenant could reset passwords of,
/// disable, or rebind operators of another. A foreign operator is reported
/// exactly like a missing one so ids can't be enumerated across tenants.
async fn require_operator_in_tenant(
    rbac: &RbacStore,
    principal: &Principal,
    oid: i64,
) -> Result<()> {
    let member = rbac
        .operator_in_tenant(oid, principal.tenant_id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    if member {
        Ok(())
    } else {
        Err(async_graphql::Error::new("operator not found"))
    }
}

/// Fail unless the caller itself holds every permission carried by
/// `role_ids`. Without this an `iam:write` / `token:write` holder (e.g. the
/// built-in security-admin) could bind the admin role (`*:*`) to an operator
/// or token and escalate to full admin. Role ids must already be validated
/// as belonging to the caller's tenant.
pub(crate) async fn require_roles_within_caller(
    rbac: &RbacStore,
    principal: &Principal,
    role_ids: &[i64],
) -> Result<()> {
    let granted = rbac
        .permissions_for_roles(role_ids)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let missing = principal.uncovered(&granted);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(async_graphql::Error::new(format!(
            "cannot grant permissions you do not hold: {}",
            missing.join(", ")
        )))
    }
}

/// [`require_operator_in_tenant`], and additionally fail if the target
/// operator holds any permission the caller lacks. Resetting a more
/// privileged operator's password is a direct escalation (log in as them);
/// disabling, re-enabling or stripping their roles is a lower-privileged
/// caller overruling a higher one.
async fn require_can_manage_operator(
    rbac: &RbacStore,
    principal: &Principal,
    oid: i64,
) -> Result<()> {
    require_operator_in_tenant(rbac, principal, oid).await?;
    let target = rbac
        .permissions_for_operator(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    if principal.uncovered(&target).is_empty() {
        Ok(())
    } else {
        Err(async_graphql::Error::new(
            "cannot manage an operator holding permissions you do not hold",
        ))
    }
}

// ── Mutation resolvers ──────────────────────────────────────────────────────

pub async fn resolve_create_operator(
    ctx: &Context<'_>,
    username: String,
    password: String,
    role_ids: Vec<ID>,
) -> Result<OperatorOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;

    let parsed: Vec<i64> = role_ids
        .iter()
        .map(|r| parse_id(r, "role"))
        .collect::<Result<_>>()?;
    if !parsed.is_empty() {
        rbac.validate_role_ids_for_tenant(principal.tenant_id, &parsed)
            .await
            .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
        require_roles_within_caller(rbac, principal, &parsed).await?;
    }

    let op = ops
        .create(&username, &password)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;

    let now = now_s();
    for rid in &parsed {
        rbac.grant_role(op.id, *rid, principal.operator_id, now)
            .await
            .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    }

    build_operator_output(rbac, op).await
}

pub async fn resolve_disable_operator(ctx: &Context<'_>, id: ID) -> Result<OperatorOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let oid = parse_id(&id, "operator")?;
    require_can_manage_operator(rbac, principal, oid).await?;
    ops.disable(oid, now_s())
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let op = ops
        .find_by_id(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .ok_or_else(|| async_graphql::Error::new("operator not found"))?;
    build_operator_output(rbac, op).await
}

pub async fn resolve_enable_operator(ctx: &Context<'_>, id: ID) -> Result<OperatorOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let oid = parse_id(&id, "operator")?;
    require_can_manage_operator(rbac, principal, oid).await?;
    ops.enable(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let op = ops
        .find_by_id(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .ok_or_else(|| async_graphql::Error::new("operator not found"))?;
    build_operator_output(rbac, op).await
}

pub async fn resolve_set_operator_password(
    ctx: &Context<'_>,
    id: ID,
    new_password: String,
) -> Result<bool> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let oid = parse_id(&id, "operator")?;
    require_can_manage_operator(rbac, principal, oid).await?;
    ops.set_password(oid, &new_password)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    Ok(true)
}

pub async fn resolve_grant_role(
    ctx: &Context<'_>,
    operator_id: ID,
    role_id: ID,
) -> Result<OperatorOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;

    let oid = parse_id(&operator_id, "operator")?;
    let rid = parse_id(&role_id, "role")?;
    rbac.validate_role_ids_for_tenant(principal.tenant_id, &[rid])
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    // Granting a role to another tenant's operator would give it bindings in
    // two tenants, which locks it out of login.
    require_operator_in_tenant(rbac, principal, oid).await?;
    require_roles_within_caller(rbac, principal, &[rid]).await?;
    rbac.grant_role(oid, rid, principal.operator_id, now_s())
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let op = ops
        .find_by_id(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .ok_or_else(|| async_graphql::Error::new("operator not found"))?;
    build_operator_output(rbac, op).await
}

pub async fn resolve_revoke_role(
    ctx: &Context<'_>,
    operator_id: ID,
    role_id: ID,
) -> Result<OperatorOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let ops = ctx.data::<Arc<OperatorStore>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let oid = parse_id(&operator_id, "operator")?;
    let rid = parse_id(&role_id, "role")?;
    rbac.validate_role_ids_for_tenant(principal.tenant_id, &[rid])
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    require_can_manage_operator(rbac, principal, oid).await?;
    rbac.revoke_role(oid, rid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
    let op = ops
        .find_by_id(oid)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .ok_or_else(|| async_graphql::Error::new("operator not found"))?;
    build_operator_output(rbac, op).await
}

pub async fn resolve_set_token_roles(
    ctx: &Context<'_>,
    token_id: ID,
    role_ids: Vec<ID>,
) -> Result<ApiTokenOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let token_store = ctx.data::<Arc<crate::api_tokens::ApiTokenStore>>()?;
    let tid = parse_id(&token_id, "token")?;

    let parsed: Vec<i64> = role_ids
        .iter()
        .map(|r| parse_id(r, "role"))
        .collect::<Result<_>>()?;
    if !parsed.is_empty() {
        rbac.validate_role_ids_for_tenant(principal.tenant_id, &parsed)
            .await
            .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;
        require_roles_within_caller(rbac, principal, &parsed).await?;
    }
    // The role-id validation above already rejects cross-tenant role ids,
    // but we still need to confirm the *target token* is in the caller's
    // tenant — otherwise an admin in tenant A could rebind tenant B's
    // token to a (validly tenant-A) role. Looking up via the tenant-scoped
    // list converts that into a plain "not found".
    let row = token_store
        .list(principal.tenant_id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .into_iter()
        .find(|t| t.id == tid)
        .ok_or_else(|| async_graphql::Error::new("token not found"))?;

    rbac.set_token_roles(tid, &parsed)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;

    // Re-fetch so the returned output reflects the just-applied changes
    // (today this is a no-op since none of the surfaced fields depend on
    // role bindings, but keeps the resolver honest if that ever changes).
    Ok(row.into())
}

pub async fn resolve_set_token_scopes(
    ctx: &Context<'_>,
    token_id: ID,
    scopes: Vec<TokenScopeInput>,
) -> Result<ApiTokenOutput> {
    let principal = ctx.data::<Arc<Principal>>()?;
    let rbac = ctx.data::<Arc<RbacStore>>()?;
    let token_store = ctx.data::<Arc<crate::api_tokens::ApiTokenStore>>()?;
    let tid = parse_id(&token_id, "token")?;

    // Tenant-gate the target token before applying scope changes (see
    // resolve_set_token_roles for the same pattern).
    let row = token_store
        .list(principal.tenant_id)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?
        .into_iter()
        .find(|t| t.id == tid)
        .ok_or_else(|| async_graphql::Error::new("token not found"))?;

    let pairs: Vec<(String, String)> = scopes
        .into_iter()
        .map(|s| (s.scope_type, s.scope_value))
        .collect();
    rbac.set_token_scopes(tid, &pairs)
        .await
        .map_err(|e| async_graphql::Error::new(format!("{e:#}")))?;

    Ok(row.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api_tokens::ApiTokenStore,
        rbac::{BuiltInRole, Permission},
    };
    use async_graphql::{EmptySubscription, InputObject, Object, Request, Schema};
    use sqlx::sqlite::SqlitePool;
    use std::collections::HashSet;

    struct Q;
    #[Object]
    impl Q {
        async fn me(&self, ctx: &Context<'_>) -> Result<MeOutput> {
            resolve_me(ctx).await
        }
        async fn operators(&self, ctx: &Context<'_>) -> Result<Vec<OperatorOutput>> {
            resolve_operators(ctx).await
        }
        async fn operator(&self, ctx: &Context<'_>, id: ID) -> Result<Option<OperatorOutput>> {
            resolve_operator(ctx, id).await
        }
        async fn roles(&self, ctx: &Context<'_>) -> Result<Vec<RoleOutput>> {
            resolve_roles(ctx).await
        }
    }

    #[derive(InputObject)]
    struct ScopeIn {
        scope_type: String,
        scope_value: String,
    }
    impl From<ScopeIn> for TokenScopeInput {
        fn from(s: ScopeIn) -> Self {
            Self {
                scope_type: s.scope_type,
                scope_value: s.scope_value,
            }
        }
    }

    struct M;
    #[Object]
    impl M {
        async fn create_operator(
            &self,
            ctx: &Context<'_>,
            username: String,
            password: String,
            #[graphql(default_with = "Vec::new()")] role_ids: Vec<ID>,
        ) -> Result<OperatorOutput> {
            resolve_create_operator(ctx, username, password, role_ids).await
        }
        async fn disable_operator(&self, ctx: &Context<'_>, id: ID) -> Result<OperatorOutput> {
            resolve_disable_operator(ctx, id).await
        }
        async fn enable_operator(&self, ctx: &Context<'_>, id: ID) -> Result<OperatorOutput> {
            resolve_enable_operator(ctx, id).await
        }
        async fn set_operator_password(
            &self,
            ctx: &Context<'_>,
            id: ID,
            new_password: String,
        ) -> Result<bool> {
            resolve_set_operator_password(ctx, id, new_password).await
        }
        async fn grant_role(
            &self,
            ctx: &Context<'_>,
            operator_id: ID,
            role_id: ID,
        ) -> Result<OperatorOutput> {
            resolve_grant_role(ctx, operator_id, role_id).await
        }
        async fn revoke_role(
            &self,
            ctx: &Context<'_>,
            operator_id: ID,
            role_id: ID,
        ) -> Result<OperatorOutput> {
            resolve_revoke_role(ctx, operator_id, role_id).await
        }
        async fn set_token_roles(
            &self,
            ctx: &Context<'_>,
            token_id: ID,
            role_ids: Vec<ID>,
        ) -> Result<ApiTokenOutput> {
            resolve_set_token_roles(ctx, token_id, role_ids).await
        }
    }

    async fn harness() -> (Schema<Q, M, EmptySubscription>, SqlitePool) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let ops = Arc::new(OperatorStore::new(pool.clone()));
        let rbac = Arc::new(RbacStore::new(pool.clone()));
        let tokens = Arc::new(ApiTokenStore::new(pool.clone()));
        let principal = Arc::new(Principal::test_admin());
        let schema = Schema::build(Q, M, EmptySubscription)
            .data(ops)
            .data(rbac)
            .data(tokens)
            .data(principal)
            .finish();
        (schema, pool)
    }

    /// Two tenants: the seeded default (1) with operator "bob" holding its
    /// viewer role, and "acme" (2) with operator "dave" holding acme's viewer
    /// role. Returns a schema whose caller is a wildcard admin *of acme*,
    /// plus bob's and dave's ids and acme's tenant id.
    async fn two_tenant_harness() -> (Schema<Q, M, EmptySubscription>, SqlitePool, i64, i64, i64) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let acme: i64 = sqlx::query_scalar(
            "INSERT INTO tenants (slug, name, retention_s, created_at) \
             VALUES ('acme', 'Acme', 604800, 0) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        crate::rbac::bootstrap_tenant(&pool, acme, 0).await.unwrap();

        let ops = Arc::new(OperatorStore::new(pool.clone()));
        let rbac = Arc::new(RbacStore::new(pool.clone()));
        let bob = ops.create("bob", "bobpassword1").await.unwrap().id;
        let default_viewer = rbac.builtin_role_id(1, BuiltInRole::Viewer).await.unwrap();
        rbac.grant_role(bob, default_viewer, None, 0).await.unwrap();
        let dave = ops.create("dave", "davepassword1").await.unwrap().id;
        let acme_viewer = rbac
            .builtin_role_id(acme, BuiltInRole::Viewer)
            .await
            .unwrap();
        rbac.grant_role(dave, acme_viewer, None, 0).await.unwrap();

        let mut principal = Principal::test_admin();
        principal.tenant_id = acme;
        principal.tenant_slug = "acme".to_string();
        let schema = Schema::build(Q, M, EmptySubscription)
            .data(ops)
            .data(rbac)
            .data(Arc::new(ApiTokenStore::new(pool.clone())))
            .data(Arc::new(principal))
            .finish();
        (schema, pool, bob, dave, acme)
    }

    fn not_found(resp: async_graphql::Response) {
        assert_eq!(
            resp.errors.len(),
            1,
            "expected one error, got {:?}",
            resp.errors
        );
        assert_eq!(resp.errors[0].message, "operator not found");
    }

    /// An admin of tenant "acme" cannot touch an operator that belongs only to
    /// the default tenant: every operator-targeting mutation reports it as not
    /// found, and nothing changes.
    #[tokio::test]
    async fn operator_mutations_are_tenant_scoped() {
        let (schema, pool, bob, _dave, acme) = two_tenant_harness().await;
        let rbac = RbacStore::new(pool.clone());
        let acme_admin = rbac
            .builtin_role_id(acme, BuiltInRole::Admin)
            .await
            .unwrap();
        let default_viewer = rbac.builtin_role_id(1, BuiltInRole::Viewer).await.unwrap();

        not_found(
            schema
                .execute(format!(
                    r#"mutation {{ setOperatorPassword(id: "{bob}", newPassword: "attackerpw1") }}"#
                ))
                .await,
        );
        not_found(
            schema
                .execute(format!(
                    r#"mutation {{ disableOperator(id: "{bob}") {{ id }} }}"#
                ))
                .await,
        );
        not_found(
            schema
                .execute(format!(
                    r#"mutation {{ enableOperator(id: "{bob}") {{ id }} }}"#
                ))
                .await,
        );
        not_found(
            schema
                .execute(format!(
                    r#"mutation {{ grantRole(operatorId: "{bob}", roleId: "{acme_admin}") {{ id }} }}"#
                ))
                .await,
        );
        // Revoking another tenant's role is refused on the role check alone.
        let resp = schema
            .execute(format!(
                r#"mutation {{ revokeRole(operatorId: "{bob}", roleId: "{default_viewer}") {{ id }} }}"#
            ))
            .await;
        assert_eq!(resp.errors.len(), 1, "{:?}", resp.errors);

        // Nothing changed: bob's password, status and roles are intact.
        let ops = OperatorStore::new(pool);
        assert!(ops
            .verify_password("bob", "bobpassword1")
            .await
            .unwrap()
            .is_some());
        assert_eq!(rbac.operator_tenant_ids(bob).await.unwrap(), vec![1]);
        assert_eq!(
            rbac.operator_role_ids(bob).await.unwrap(),
            vec![default_viewer]
        );
    }

    /// The operators list and single-operator lookup only show the caller's
    /// tenant.
    #[tokio::test]
    async fn operator_queries_are_tenant_scoped() {
        let (schema, _pool, bob, dave, _acme) = two_tenant_harness().await;
        let data = ok(schema.execute("{ operators { id username } }").await);
        let names: Vec<&str> = data["operators"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["username"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["dave"]);

        let data = ok(schema
            .execute(format!(r#"{{ operator(id: "{bob}") {{ id }} }}"#))
            .await);
        assert!(data["operator"].is_null());
        let data = ok(schema
            .execute(format!(r#"{{ operator(id: "{dave}") {{ username }} }}"#))
            .await);
        assert_eq!(data["operator"]["username"], "dave");
    }

    /// Operators of the caller's own tenant remain fully manageable.
    #[tokio::test]
    async fn own_tenant_operator_still_manageable() {
        let (schema, pool, _bob, dave, acme) = two_tenant_harness().await;
        let rbac = RbacStore::new(pool.clone());
        let acme_admin = rbac
            .builtin_role_id(acme, BuiltInRole::Admin)
            .await
            .unwrap();

        ok(schema
            .execute(format!(
                r#"mutation {{ setOperatorPassword(id: "{dave}", newPassword: "newdavepw1") }}"#
            ))
            .await);
        ok(schema
            .execute(format!(
                r#"mutation {{ grantRole(operatorId: "{dave}", roleId: "{acme_admin}") {{ id }} }}"#
            ))
            .await);
        ok(schema
            .execute(format!(
                r#"mutation {{ disableOperator(id: "{dave}") {{ id }} }}"#
            ))
            .await);
        assert_eq!(rbac.operator_tenant_ids(dave).await.unwrap(), vec![acme]);
    }

    fn ok(resp: async_graphql::Response) -> serde_json::Value {
        assert!(resp.errors.is_empty(), "graphql errors: {:?}", resp.errors);
        serde_json::to_value(&resp.data).unwrap()
    }

    #[tokio::test]
    async fn roles_query_lists_builtins_with_permissions() {
        let (schema, _) = harness().await;
        let resp = schema
            .execute("{ roles { name builtIn permissions } }")
            .await;
        let data = ok(resp);
        let names: Vec<&str> = data["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        for r in BuiltInRole::all() {
            assert!(names.contains(&r.as_str()), "missing role {}", r.as_str());
        }
        let admin = data["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "admin")
            .unwrap();
        assert!(admin["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "*:*"));
    }

    #[tokio::test]
    async fn create_operator_with_role_grants_it() {
        let (schema, pool) = harness().await;
        let rbac = RbacStore::new(pool);
        let viewer_id = rbac.builtin_role_id(1, BuiltInRole::Viewer).await.unwrap();

        let resp = schema
            .execute(format!(
                r#"mutation {{ createOperator(username: "alice", password: "longenoughpw", roleIds: ["{viewer_id}"]) {{
                    id username roles {{ name }}
                }} }}"#
            ))
            .await;
        let data = ok(resp);
        assert_eq!(data["createOperator"]["username"], "alice");
        let role_names: Vec<&str> = data["createOperator"]["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(role_names, vec!["viewer"]);
    }

    #[tokio::test]
    async fn disable_then_enable_round_trip() {
        let (schema, _) = harness().await;
        let resp = schema
            .execute(
                r#"mutation { createOperator(username: "bob", password: "longenoughpw") { id } }"#,
            )
            .await;
        let id = ok(resp)["createOperator"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let resp = schema
            .execute(format!(
                r#"mutation {{ disableOperator(id: "{id}") {{ disabledAt }} }}"#
            ))
            .await;
        assert!(!ok(resp)["disableOperator"]["disabledAt"].is_null());

        let resp = schema
            .execute(format!(
                r#"mutation {{ enableOperator(id: "{id}") {{ disabledAt }} }}"#
            ))
            .await;
        assert!(ok(resp)["enableOperator"]["disabledAt"].is_null());
    }

    #[tokio::test]
    async fn grant_then_revoke_role() {
        let (schema, pool) = harness().await;
        let rbac = RbacStore::new(pool);
        let viewer = rbac.builtin_role_id(1, BuiltInRole::Viewer).await.unwrap();

        let resp = schema
            .execute(
                r#"mutation { createOperator(username: "carol", password: "longenoughpw") { id } }"#,
            )
            .await;
        let id = ok(resp)["createOperator"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let resp = schema
            .execute(format!(
                r#"mutation {{ grantRole(operatorId: "{id}", roleId: "{viewer}") {{ roles {{ name }} }} }}"#
            ))
            .await;
        let names: Vec<String> = ok(resp)["grantRole"]["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["viewer"]);

        let resp = schema
            .execute(format!(
                r#"mutation {{ revokeRole(operatorId: "{id}", roleId: "{viewer}") {{ roles {{ name }} }} }}"#
            ))
            .await;
        assert!(ok(resp)["revokeRole"]["roles"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn set_token_roles_round_trip() {
        let (schema, pool) = harness().await;
        let rbac = RbacStore::new(pool.clone());
        let store = ApiTokenStore::new(pool);
        let (tok, _pt) = store.create("grafana", 1, None, None).await.unwrap();
        let viewer = rbac.builtin_role_id(1, BuiltInRole::Viewer).await.unwrap();

        let resp = schema
            .execute(format!(
                r#"mutation {{ setTokenRoles(tokenId: "{}", roleIds: ["{viewer}"]) {{ id }} }}"#,
                tok.id
            ))
            .await;
        ok(resp);

        let principal = rbac.resolve(tok.id, None, 1).await.unwrap();
        assert!(principal.allows(&Permission::new("node:read")));
        assert!(!principal.allows(&Permission::new("rule:write")));
    }

    #[tokio::test]
    async fn me_returns_principal_view() {
        // Build a non-admin principal so we exercise the permission listing
        // path, then query `me` and confirm it round-trips.
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let ops = Arc::new(OperatorStore::new(pool.clone()));
        let rbac = Arc::new(RbacStore::new(pool.clone()));
        let tokens = Arc::new(ApiTokenStore::new(pool.clone()));

        let mut perms = HashSet::new();
        perms.insert(Permission::new("iam:read"));
        perms.insert(Permission::new("node:read"));
        let principal = Arc::new(Principal::from_test_parts(perms));

        let schema = Schema::build(Q, M, EmptySubscription)
            .data(ops)
            .data(rbac)
            .data(tokens)
            .data(principal)
            .finish();

        let resp = schema
            .execute(Request::new(
                "{ me { tokenId tenantId operator { id } permissions } }",
            ))
            .await;
        let data = ok(resp);
        assert_eq!(data["me"]["tenantId"], "1");
        assert!(data["me"]["operator"].is_null());
        let perms: Vec<&str> = data["me"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        assert!(perms.contains(&"iam:read"));
        assert!(perms.contains(&"node:read"));
    }

    /// Default tenant, caller holding exactly the built-in security-admin
    /// role's permissions (iam:* and token:* write, but not `*:*`). Seeds an
    /// operator "root" with the admin role and "vic" with the viewer role.
    /// Returns (schema, pool, root_id, vic_id).
    async fn security_admin_harness() -> (Schema<Q, M, EmptySubscription>, SqlitePool, i64, i64) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let ops = Arc::new(OperatorStore::new(pool.clone()));
        let rbac = Arc::new(RbacStore::new(pool.clone()));
        let admin = rbac.builtin_role_id(1, BuiltInRole::Admin).await.unwrap();
        let viewer = rbac.builtin_role_id(1, BuiltInRole::Viewer).await.unwrap();
        let sec = rbac
            .builtin_role_id(1, BuiltInRole::SecurityAdmin)
            .await
            .unwrap();
        let root = ops.create("root", "rootpassword1").await.unwrap().id;
        rbac.grant_role(root, admin, None, 0).await.unwrap();
        let vic = ops.create("vic", "vicpassword12").await.unwrap().id;
        rbac.grant_role(vic, viewer, None, 0).await.unwrap();

        let perms = rbac.permissions_for_roles(&[sec]).await.unwrap();
        let principal = Arc::new(Principal::from_test_parts(perms));
        let schema = Schema::build(Q, M, EmptySubscription)
            .data(ops)
            .data(rbac)
            .data(Arc::new(ApiTokenStore::new(pool.clone())))
            .data(principal)
            .finish();
        (schema, pool, root, vic)
    }

    fn err_msg(resp: async_graphql::Response) -> String {
        assert!(
            !resp.errors.is_empty(),
            "expected an error, got {:?}",
            resp.data
        );
        resp.errors[0].message.clone()
    }

    async fn role_id(pool: &SqlitePool, role: BuiltInRole) -> i64 {
        RbacStore::new(pool.clone())
            .builtin_role_id(1, role)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn security_admin_cannot_grant_admin_role() {
        let (schema, pool, _root, vic) = security_admin_harness().await;
        let admin = role_id(&pool, BuiltInRole::Admin).await;
        let msg = err_msg(
            schema
                .execute(format!(
                    r#"mutation {{ grantRole(operatorId: "{vic}", roleId: "{admin}") {{ id }} }}"#
                ))
                .await,
        );
        assert!(
            msg.contains("cannot grant permissions you do not hold"),
            "{msg}"
        );
        assert!(msg.contains("*:*"), "{msg}");
        let held = RbacStore::new(pool.clone())
            .operator_role_ids(vic)
            .await
            .unwrap();
        assert!(
            !held.contains(&admin),
            "admin role must not have been bound"
        );

        // A role whose permissions the caller does hold is still grantable.
        let operator = role_id(&pool, BuiltInRole::Operator).await;
        ok(schema
            .execute(format!(
                r#"mutation {{ grantRole(operatorId: "{vic}", roleId: "{operator}") {{ id }} }}"#
            ))
            .await);
    }

    #[tokio::test]
    async fn security_admin_cannot_create_operator_with_admin_role() {
        let (schema, pool, _root, _vic) = security_admin_harness().await;
        let admin = role_id(&pool, BuiltInRole::Admin).await;
        let msg = err_msg(
            schema
                .execute(format!(
                    r#"mutation {{ createOperator(username: "mallory", password: "longenoughpw", roleIds: ["{admin}"]) {{ id }} }}"#
                ))
                .await,
        );
        assert!(
            msg.contains("cannot grant permissions you do not hold"),
            "{msg}"
        );
        let ops = OperatorStore::new(pool);
        assert!(
            ops.find_by_username("mallory").await.unwrap().is_none(),
            "operator must not be created when the grant is refused"
        );
    }

    #[tokio::test]
    async fn security_admin_cannot_bind_admin_role_to_token() {
        let (schema, pool, _root, _vic) = security_admin_harness().await;
        let admin = role_id(&pool, BuiltInRole::Admin).await;
        let (tok, _) = ApiTokenStore::new(pool.clone())
            .create("ci", 1, None, Some("test"))
            .await
            .unwrap();
        let msg = err_msg(
            schema
                .execute(format!(
                    r#"mutation {{ setTokenRoles(tokenId: "{}", roleIds: ["{admin}"]) {{ id }} }}"#,
                    tok.id
                ))
                .await,
        );
        assert!(
            msg.contains("cannot grant permissions you do not hold"),
            "{msg}"
        );
        let bound: Vec<i64> =
            sqlx::query_scalar("SELECT role_id FROM api_token_roles WHERE token_id = ?")
                .bind(tok.id)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(bound.is_empty());
    }

    #[tokio::test]
    async fn security_admin_cannot_take_over_admin_operator() {
        let (schema, pool, root, vic) = security_admin_harness().await;
        let admin = role_id(&pool, BuiltInRole::Admin).await;
        for m in [
            format!(
                r#"mutation {{ setOperatorPassword(id: "{root}", newPassword: "hijackedpass1") }}"#
            ),
            format!(r#"mutation {{ disableOperator(id: "{root}") {{ id }} }}"#),
            format!(r#"mutation {{ enableOperator(id: "{root}") {{ id }} }}"#),
            format!(
                r#"mutation {{ revokeRole(operatorId: "{root}", roleId: "{admin}") {{ id }} }}"#
            ),
        ] {
            let msg = err_msg(schema.execute(m.clone()).await);
            assert!(msg.contains("cannot manage an operator"), "{m}: {msg}");
        }
        let ops = OperatorStore::new(pool.clone());
        let row = ops.find_by_id(root).await.unwrap().unwrap();
        assert!(row.disabled_at.is_none());
        assert!(ops
            .verify_password("root", "rootpassword1")
            .await
            .unwrap()
            .is_some());
        assert!(RbacStore::new(pool)
            .operator_role_ids(root)
            .await
            .unwrap()
            .contains(&admin));

        // A less privileged operator can still be managed.
        ok(schema
            .execute(format!(
                r#"mutation {{ setOperatorPassword(id: "{vic}", newPassword: "newvicpass12") }}"#
            ))
            .await);
        ok(schema
            .execute(format!(
                r#"mutation {{ disableOperator(id: "{vic}") {{ id }} }}"#
            ))
            .await);
    }
}

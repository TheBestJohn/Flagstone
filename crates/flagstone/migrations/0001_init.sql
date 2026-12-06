-- Flagstone's own tables. Collections aren't tables: every record lives in `records`, and the
-- per-collection indexes are made from the config at start-up (see src/db.rs).

-- People and sign-in --------------------------------------------------------------------------

create table users (
    id             uuid primary key,
    kind           text not null check (kind in ('person', 'service')),
    issuer         text not null,
    subject        text not null,
    email          text,
    email_verified boolean not null default false,
    name           text,
    is_admin       boolean not null default false,
    disabled       boolean not null default false,
    created_at     timestamptz not null default now(),
    last_seen_at   timestamptz,
    -- Waiting for an admin to approve the account. Such an account is also disabled until then.
    pending        boolean not null default false,
    unique (issuer, subject)
);
create index users_email on users (lower(email));
-- Flagstone's own accounts have the issuer 'local' and their user id as their subject, and
-- there's one per email address.
create unique index users_local_email on users (lower(email)) where issuer = 'local';

-- Provider groups have an issuer and an explicit group/role kind. Local and team groups have
-- neither. A provider may only join groups with the same origin and kind. Teams are groups their
-- own managers run.
create table groups (
    id         uuid primary key,
    name       text not null unique,
    source     text not null check (source in ('oidc', 'local', 'team')),
    created_at timestamptz not null default now(),
    issuer     text,
    kind       text check (kind in ('group', 'role')),
    constraint groups_origin check (
        (source = 'oidc' and issuer is not null and issuer <> '' and kind is not null)
        or (source <> 'oidc' and issuer is null and kind is null)
    )
);

-- A membership from the provider (replaced at each sign-in) and a local one can sit side by side.
create table group_members (
    group_id uuid not null references groups (id) on delete cascade,
    user_id  uuid not null references users (id) on delete cascade,
    source   text not null check (source in ('oidc', 'local')),
    manager  boolean not null default false,
    primary key (group_id, user_id, source)
);
create index group_members_user on group_members (user_id);

-- A provider whose people move_provider has begun moving to another. Until everyone in one of
-- its groups has moved, the group stays with it, and the new provider's sign-ins may join it too,
-- so nobody loses a group part way through. The row goes once the old provider has no groups.
create table provider_moves (
    from_issuer text not null,
    to_issuer   text not null,
    primary key (from_issuer, to_issuer)
);

create table sessions (
    id           uuid primary key,
    token_hash   bytea not null unique,
    user_id      uuid not null references users (id) on delete cascade,
    provider     text,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz not null,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    user_agent   text
);
create index sessions_user on sessions (user_id);

create table api_keys (
    id           uuid primary key,
    user_id      uuid not null references users (id) on delete cascade,
    name         text not null,
    prefix       text not null,
    token_hash   bytea not null unique,
    created_by   uuid references users (id) on delete set null,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    -- What a key is for. One with an audience only works where the host asks for that audience.
    -- One without works as a bearer token everywhere.
    audience     text
);
create index api_keys_user on api_keys (user_id);

-- A sign-in under way with the provider, between /auth/login and /auth/callback.
create table login_states (
    state         text primary key,
    provider      text not null,
    nonce         text not null,
    pkce_verifier text not null,
    redirect_to   text not null,
    app_challenge text not null,
    created_at    timestamptz not null default now()
);

-- The one-time code an app swaps for a session at /auth/exchange.
create table exchange_codes (
    code_hash     bytea primary key,
    user_id       uuid not null references users (id) on delete cascade,
    provider      text not null,
    app_challenge text not null,
    expires_at    timestamptz not null
);

-- Flagstone's own accounts -----------------------------------------------------------------------

create table passwords (
    user_id uuid primary key references users (id) on delete cascade,
    hash    text not null,
    set_at  timestamptz not null default now()
);

-- Links sent by email, or handed over by an admin: confirming an address, resetting a password,
-- and invites. Only the token's SHA-256 is kept.
create table account_tokens (
    token_hash bytea primary key,
    kind       text not null check (kind in ('verify', 'reset', 'invite')),
    user_id    uuid references users (id) on delete cascade,
    -- For an invite: the address it's for, if any, and whether it was emailed there.
    email      text,
    mailed     boolean not null default false,
    created_by uuid references users (id) on delete set null,
    -- Reset links delivered only to the mailbox can confirm it. This must not depend on
    -- created_by, an audit reference that becomes null if the issuing admin is deleted.
    confirms_email boolean not null default false check (not confirms_email or kind = 'reset'),
    created_at timestamptz not null default now(),
    expires_at timestamptz not null
);
create index account_tokens_user on account_tokens (user_id);

create table passkeys (
    id            uuid primary key,
    user_id       uuid not null references users (id) on delete cascade,
    credential_id bytea not null unique,
    -- The passkey as the WebAuthn library keeps it: its public key and counter.
    passkey       jsonb not null,
    name          text not null,
    created_at    timestamptz not null default now(),
    last_used_at  timestamptz
);
create index passkeys_user on passkeys (user_id);

-- A passkey registration or sign-in under way: the challenge, between its two requests.
create table passkey_ceremonies (
    id         uuid primary key,
    user_id    uuid references users (id) on delete cascade,
    kind       text not null check (kind in ('register', 'sign_in')),
    state      jsonb not null,
    expires_at timestamptz not null
);

-- Records and who may use them ---------------------------------------------------------------

create table records (
    id         uuid primary key,
    collection text not null,
    owner_id   uuid references users (id) on delete set null,
    data       jsonb not null,
    revision   integer not null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    created_by uuid references users (id) on delete set null,
    updated_by uuid references users (id) on delete set null,
    deleted_at timestamptz
);
create index records_collection_updated on records (collection, updated_at desc, id) where deleted_at is null;
create index records_owner on records (owner_id) where deleted_at is null;

create table record_revisions (
    record_id  uuid not null references records (id) on delete cascade,
    revision   integer not null,
    op         text not null check (op in ('create', 'update', 'delete')),
    data       jsonb not null,
    author_id  uuid references users (id) on delete set null,
    created_at timestamptz not null default now(),
    primary key (record_id, revision)
);

-- A role for a user or group, on a whole collection (record_id null) or one record, with the
-- collection's permissions it carries beside it. Roles: 1 viewer, 2 editor, 3 owner.
create table grants (
    id           uuid primary key,
    collection   text not null,
    record_id    uuid references records (id) on delete cascade,
    subject_kind text not null check (subject_kind in ('user', 'group')),
    subject_id   uuid not null,
    role         smallint not null check (role between 1 and 3),
    created_by   uuid references users (id) on delete set null,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz,
    permissions  text[] not null default '{}'
);
create unique index grants_one_per_subject
    on grants (collection, coalesce(record_id, '00000000-0000-0000-0000-000000000000'::uuid), subject_kind, subject_id);
create index grants_subject on grants (subject_kind, subject_id);
create index grants_record on grants (record_id) where record_id is not null;

-- A link that lets whoever holds its token view or edit one record, or a whole collection.
create table share_links (
    id         uuid primary key,
    token_hash bytea not null unique,
    collection text not null,
    record_id  uuid references records (id) on delete cascade,
    role       smallint not null check (role between 1 and 2),
    label      text,
    created_by uuid references users (id) on delete set null,
    created_at timestamptz not null default now(),
    expires_at timestamptz,
    revoked_at timestamptz
);
create index share_links_record on share_links (collection, record_id);

-- The words in each record's searchable fields. A row only counts if it's from the record's
-- current revision, and was made with the current settings (`spec`). Any that weren't, or are
-- missing, are made again at start-up (see src/search.rs).
create table record_search (
    record_id uuid primary key references records (id) on delete cascade,
    revision  integer not null,
    spec      text not null,
    words     tsvector not null
);
create index record_search_words on record_search using gin (words);

-- Permissions on resources the application keeps itself (see the permissions module). Each row
-- gives one permission on one resource, in one tenant, to a user or a group.
create table resource_grants (
    id            uuid primary key,
    tenant        text not null,
    resource_type text not null,
    resource_id   text not null,
    permission    text not null,
    subject_kind  text not null check (subject_kind in ('user', 'group')),
    subject_id    uuid not null,
    created_by    uuid references users (id) on delete set null,
    created_at    timestamptz not null default now(),
    expires_at    timestamptz
);
create unique index resource_grants_one
    on resource_grants (tenant, resource_type, resource_id, permission, subject_kind, subject_id);
create index resource_grants_subject on resource_grants (subject_kind, subject_id);

-- Files ------------------------------------------------------------------------------------------

-- Files listed in records' `files` fields. The contents are on disk, named by their SHA-256.
create table files (
    sha256     text primary key check (sha256 ~ '^[0-9a-f]{64}$'),
    size       bigint not null,
    created_at timestamptz not null default now()
);

-- Who has sent a file's contents lately, and so may list it in a record: `user:<id>`,
-- `share:<link id>` or `system`.
create table file_uploads (
    sha256   text not null references files (sha256) on delete cascade,
    uploader text not null,
    at       timestamptz not null default now(),
    primary key (sha256, uploader)
);
create index file_uploads_at on file_uploads (at);

-- Every file a record has ever listed. These are never cleaned up: an old revision may need one.
create table record_files (
    record_id uuid not null references records (id) on delete cascade,
    sha256    text not null references files (sha256),
    primary key (record_id, sha256)
);
create index record_files_sha256 on record_files (sha256);

-- The audit log ----------------------------------------------------------------------------------

create table audit (
    id         bigserial primary key,
    at         timestamptz not null default now(),
    actor_id   uuid,
    actor      text not null,
    action     text not null,
    collection text,
    record_id  uuid,
    detail     jsonb not null default '{}'::jsonb,
    ip         text
);
create index audit_at on audit (at desc);
create index audit_record on audit (record_id) where record_id is not null;
-- What one person has done, newest first.
create index audit_actor on audit (actor_id, id desc) where actor_id is not null;

-- Limits and background work ---------------------------------------------------------------------

-- How much of each limit someone has used. `key` is a SHA-256, as it can be an address or a
-- username. Once full_at has passed, all of it has been given back and the row isn't needed.
create table rate_limits (
    name    text not null,
    key     bytea not null,
    full_at timestamptz not null,
    primary key (name, key)
);
create index rate_limits_full_at on rate_limits (full_at);

-- Work to do in the background. A job is deleted once it's done. One that fails every time it's
-- tried is kept, with failed_at set, until someone tries it again or removes it.
create table jobs (
    id           uuid primary key,
    -- 'job:<kind>', 'every:<schedule>' or 'on:<handler>'.
    kind         text not null,
    payload      jsonb not null,
    unique_key   text,
    run_at       timestamptz not null default now(),
    attempts     integer not null default 0,
    max_attempts integer not null check (max_attempts > 0),
    -- Which run has it, and until when, unless that run says it's still going.
    lease        uuid,
    leased_until timestamptz,
    error        text,
    created_at   timestamptz not null default now(),
    failed_at    timestamptz,
    check ((lease is null) = (leased_until is null))
);
create index jobs_due on jobs (coalesce(leased_until, run_at), id) where failed_at is null;
create index jobs_failed on jobs (failed_at, id) where failed_at is not null;
-- Only those that are waiting: one that's running may have missed what another is for.
create unique index jobs_one_waiting on jobs (kind, unique_key)
    where unique_key is not null and lease is null and failed_at is null;

-- When each repeating job is next due.
create table job_schedules (
    name    text primary key,
    seconds double precision not null,
    next_at timestamptz not null
);

-- What gets a job for each matching change. Kept here, so that every process that makes a change
-- queues them, with the change. An action is all of one, or the start of one and then *.
create table event_handlers (
    name         text primary key,
    actions      text[] not null,
    max_attempts integer not null
);

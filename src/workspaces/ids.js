'use strict';

// Identifiers of workspaces and users.
// Ids are random and opaque (never sequential, never derived from a name),
// and they are the only thing that may become part of a file path, so the
// patterns here are also the path-traversal guard: an id is either the
// literal 'default' / 'owner' or a fixed prefix plus 20 hex characters.

const crypto = require('crypto');

const DEFAULT_WORKSPACE = 'default';
const OWNER_USER = 'owner';
const WORKSPACE_ID = /^ws_[a-f0-9]{20}$/;
const USER_ID = /^u_[a-f0-9]{20}$/;

const isWorkspaceId = (id) => id === DEFAULT_WORKSPACE || (typeof id === 'string' && WORKSPACE_ID.test(id));
const isUserId = (id) => id === OWNER_USER || (typeof id === 'string' && USER_ID.test(id));
const newWorkspaceId = (random = crypto.randomBytes) => `ws_${random(10).toString('hex')}`;
const newUserId = (random = crypto.randomBytes) => `u_${random(10).toString('hex')}`;

module.exports = { DEFAULT_WORKSPACE, OWNER_USER, isWorkspaceId, isUserId, newWorkspaceId, newUserId };

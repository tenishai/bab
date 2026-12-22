from __future__ import annotations

import copy

import pytest

from bab.catalogue import Catalogue
from bab.store import StoreError


class FakeStore:
    """Records tuples; answers check/list from them literally (no inheritance —
    the model's semantics are covered by `fga model test`, not here)."""

    def __init__(self, tuples=(), broken=False):
        self.tuples = set(tuples)
        self.broken = broken

    def _guard(self):
        if self.broken:
            raise StoreError("connection refused")

    def check(self, user, relation, object, context=None):
        self._guard()
        now = (context or {}).get("current_time")
        for t in self.tuples:
            if t.key != (user, relation, object):
                continue
            if t.expires_at is None:
                return True
            if now is None:
                raise StoreError("conditional tuple checked without current_time")
            if now < t.expires_at:
                return True
        return False

    def list_users(self, object, relation, user_type="user"):
        self._guard()
        return sorted(t.user for t in self.tuples
                      if t.object == object and t.relation == relation and t.user.startswith(user_type + ":"))

    def list_objects(self, user, relation, object_type):
        self._guard()
        return sorted(t.object for t in self.tuples
                      if t.user == user and t.relation == relation and t.object.startswith(object_type + ":"))

    def write(self, tuples):
        self.tuples |= set(tuples)

    def delete(self, tuples):
        self.tuples -= set(tuples)

    def read_all(self):
        self._guard()
        return sorted(self.tuples, key=str)


@pytest.fixture
def cat():
    return Catalogue.from_dict({
        "resources": ["project", "cluster", "namespace"],
        "actions": [
            {"name": "log_read", "tier": "read", "global": True},
            {"name": "pod_delete", "tier": "mutate"},
        ],
    })


class FakeDatadog:
    """Datadog's service-account application-key API, as the DatadogMinter's `http` function:
    records every call, hands out key ids, forgets a key on DELETE, 404s one already gone,
    and says whether it has a key that is asked for by id. A read made with a key it handed
    out is refused `slow` times before it is answered, the way Datadog refuses a new key for
    a moment. A key belongs to the service account it was made on and is not found under
    another, and a service account has one key per name (a second create answers 409, as
    Datadog does). `keep` makes it refuse every DELETE; `mute` makes it answer 500 when
    asked whether it has a key."""

    def __init__(self, refuse: str | None = None, slow: int = 0):
        self.keep = False
        self.mute = False
        self.calls: list[tuple[str, str, dict | None]] = []
        self.keys: dict[str, dict] = {}
        self.accounts: dict[str, str] = {}  # key id -> the service account it was made on
        self.refuse = refuse  # an error sentence Datadog answers every create with
        self.slow = slow
        self.refusals: dict[str, int] = {}  # key id -> reads still to refuse
        self.headers: list[dict] = []
        self.last_headers: dict = {}
        self.n = 0

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, body))
        self.headers.append(dict(headers))
        self.last_headers = dict(headers)
        account = url.partition("/service_accounts/")[2].partition("/")[0]
        if method == "GET" and "/application_keys/" in url:
            if self.mute:
                return 500, {"errors": ["Internal error"]}
            kid = url.rpartition("/")[2]
            return (200, {"data": {"id": kid}}) if self._has(kid, account) else (404, {"errors": ["Not found"]})
        if method == "GET":
            kid = str(headers.get("DD-APPLICATION-KEY", "")).removeprefix("secret-")
            if kid not in self.keys or self.refusals.get(kid, 0) > 0:
                self.refusals[kid] = self.refusals.get(kid, 0) - 1
                return 403, {"errors": ["Forbidden"]}
            return 200, {}
        _, _, key_id = url.rpartition("/application_keys/") if "/application_keys/" in url else (None, None, "")
        if method == "POST":
            if self.refuse:
                return 403, {"errors": [{"title": "Forbidden", "detail": self.refuse}]}
            attrs = body["data"]["attributes"]
            if any(k["name"] == attrs["name"] and self.accounts.get(i) == account for i, k in self.keys.items()):
                return 409, {"errors": [f"An application key with the name {attrs['name']} already exists"]}
            self.n += 1
            kid = f"kid-{self.n}"
            self.keys[kid] = {"name": attrs["name"], "scopes": list(attrs["scopes"])}
            self.accounts[kid] = account
            self.refusals[kid] = self.slow
            return 201, {"data": {"type": "application_keys", "id": kid,
                                  "attributes": {**self.keys[kid], "key": f"secret-{kid}"}}}
        if method == "DELETE":
            if self.keep:
                return 500, {"errors": ["Internal error"]}
            if not self._has(key_id, account):
                return 404, {"errors": ["Not found"]}
            del self.keys[key_id]
            return 204, {}
        return 405, {"errors": ["method"]}

    def _has(self, kid: str, account: str) -> bool:
        return kid in self.keys and self.accounts.get(kid) == account


class FakeKeys:
    """A key store as a minter sees it. `stored` is what the store holds; `mounted` is what a
    restart would read, which is `stored` as of the last `deliver()`. `broken` refuses every
    call to the store itself, with `error` when one is given."""

    def __init__(self):
        self.stored: dict[str, dict] = {}
        self.mounted: dict[str, dict] = {}
        self.broken = False
        self.error: Exception | None = None
        self.redelivered = 0  # how often a minter asked for the delivery again

    def _guard(self):
        if self.broken:
            from bab.service.keys import KeyStoreError
            raise self.error or KeyStoreError("the secret store answered HTTP 503")

    def get(self, name):
        return copy.deepcopy(self.mounted.get(name))

    def all(self):
        return copy.deepcopy(self.mounted)

    def names(self):
        self._guard()
        return set(self.stored)

    def put(self, name, record):
        self._guard()
        self.stored[name] = copy.deepcopy(record)

    def remove(self, name):
        self._guard()
        self.stored.pop(name, None)

    def redeliver(self):
        self._guard()
        self.redelivered += 1

    def deliver(self):
        self.mounted = copy.deepcopy(self.stored)


class FakeGitHub:
    """GitHub's App API as the GitHubMinter's `http` function: the app, one installation,
    installation tokens that echo what they were narrowed to, a repository count."""

    def __init__(self, refuse: str | None = None, installation: str = "777"):
        self.calls: list[tuple[str, str, dict | None]] = []
        self.headers: list[dict] = []
        self.refuse = refuse
        self.installation = installation
        self.n = 0

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, body))
        self.headers.append(dict(headers))
        path = url.split("/", 3)[3] if url.count("/") >= 3 else ""
        if method == "GET" and path == "app":
            return 200, {"id": 4242, "slug": "acme-room"}
        if method == "GET" and path == f"app/installations/{self.installation}":
            return 200, {"id": int(self.installation), "app_slug": "acme-room", "account": {"login": "acme"}}
        if method == "GET" and path.startswith("app/installations/"):
            return 404, {"message": "Not Found"}
        if method == "POST" and path == f"app/installations/{self.installation}/access_tokens":
            if self.refuse:
                return 422, {"message": self.refuse}
            self.n += 1
            out = {"token": f"ghs-{self.n}", "expires_at": "2026-10-30T15:05:00Z", "permissions": body["permissions"]}
            if body.get("repositories"):
                out["repositories"] = [{"name": r} for r in body["repositories"]]
            return 201, out
        if method == "GET" and path.startswith("installation/repositories"):
            return 200, {"total_count": 3}
        return 405, {"message": "method"}


class FakeAmplitude:
    """Amplitude's token endpoint as the AmplitudeMinter's `http` function: one service
    account, a token per exchange that lives `expires_in` seconds. `old_scope` makes it an
    account that refuses `all:read` as invalid and knows the scope as `mcp:read`. A wrong
    secret is refused in a sentence that repeats it, which a vendor may do and bab must not."""

    def __init__(self, client_id: str = "svc-1", client_secret: str = "amp-s3cret", expires_in: int = 3600,
                 old_scope: bool = False):
        self.client_id, self.client_secret, self.expires_in, self.old_scope = client_id, client_secret, expires_in, old_scope
        self.calls: list[tuple[str, str, dict, dict]] = []
        self.n = 0

    def __call__(self, method, url, headers, form):
        form = dict(form or {})
        self.calls.append((method, url, dict(headers), form))
        if method != "POST" or not url.endswith("/token") or form.get("grant_type") != "client_credentials":
            return 400, {"error": "unsupported_grant_type"}
        if (form.get("client_id"), form.get("client_secret")) != (self.client_id, self.client_secret):
            return 401, {"error": "invalid_client",
                         "error_description": f"client authentication failed for secret {form.get('client_secret')}"}
        if form.get("scope") != ("mcp:read" if self.old_scope else "all:read"):
            return 400, {"error": "invalid_scope", "error_description": "the requested scope is unknown"}
        self.n += 1
        return 200, {"access_token": f"amp-{self.n}", "token_type": "Bearer", "expires_in": self.expires_in,
                     "scope": form["scope"]}


class FakeWiz:
    """Wiz's token address as the WizMinter's `http` function: one integration, whose client
    id and secret are answered with a token. A wrong secret is refused in a sentence that
    repeats it, which a vendor may do and bab must not."""

    def __init__(self, client_id: str = "wiz-client-1", client_secret: str = "wiz-s3cret"):
        self.client_id, self.client_secret = client_id, client_secret
        self.calls: list[tuple[str, str, dict, dict]] = []

    def __call__(self, method, url, headers, form):
        form = dict(form or {})
        self.calls.append((method, url, dict(headers), form))
        if (form.get("client_id"), form.get("client_secret")) != (self.client_id, self.client_secret):
            return 401, {"error": "access_denied",
                         "error_description": f"Unauthorized for secret {form.get('client_secret')}"}
        return 200, {"access_token": "wiz-api-token-1", "token_type": "Bearer", "expires_in": 86400}


def fake_jwt(claims: dict) -> str:
    """An unsigned JWT with these claims: what the metadata server's identity endpoint answers."""
    import base64
    import json

    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'RS256', 'typ': 'JWT'})}.{b64(claims)}.sig"


BAB_EMAIL = "bab-access@example-project.iam.gserviceaccount.com"


class FakeGoogle:
    """The metadata server, the IAM Credentials API and Resource Manager as the GcpMinter's
    `http` function: bab's own token and identity, impersonation that echoes the account it
    was asked for, projects bab may or may not read, a folder's projects over two pages."""

    def __init__(self, forbidden: tuple[str, ...] = ("locked-project",), refuse_impersonation: str | None = None,
                 vertex_forbidden: tuple[str, ...] = ("europe-west9",), links: tuple[str, ...] | None = None):
        self.calls: list[tuple[str, str, dict | None]] = []
        self.headers: list[dict] = []
        self.forbidden = set(forbidden)
        self.vertex_forbidden = set(vertex_forbidden)
        self.refuse_impersonation = refuse_impersonation
        self.links = links  # the accounts a token may be asked through; None means any
        self.n = 0

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, body))
        self.headers.append(dict(headers))
        if url.startswith("http://metadata.google.internal/"):
            if headers.get("Metadata-Flavor") != "Google":
                return 403, {}
            path = url.split("/service-accounts/default/", 1)[1]
            if path.startswith("token"):
                self.n += 1
                return 200, {"access_token": f"own-{self.n}", "expires_in": 1800, "token_type": "Bearer"}
            if path.startswith("identity"):
                aud = url.split("audience=")[1].split("&")[0]
                return 200, {"text": fake_jwt({"sub": "1122334455", "email": BAB_EMAIL, "aud": aud, "iss": "https://accounts.google.com"})}
            if path.startswith("?recursive=true"):
                return 200, {"aliases": ["default"], "email": BAB_EMAIL, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}
            return 404, {}
        if ":generateAccessToken" in url:
            if self.refuse_impersonation:
                return 403, {"error": {"code": 403, "message": self.refuse_impersonation, "status": "PERMISSION_DENIED"}}
            sa = url.rsplit("/serviceAccounts/", 1)[1].split(":")[0]
            through = [d.rsplit("/", 1)[1] for d in (body or {}).get("delegates", [])]
            if self.links is not None and any(t not in self.links for t in through):
                return 403, {"error": {"code": 403, "message": "Permission 'iam.serviceAccounts.getAccessToken' denied", "status": "PERMISSION_DENIED"}}
            self.n += 1
            return 200, {"accessToken": f"imp-{self.n}-{sa}", "expireTime": "2026-11-01T13:00:00.123456Z"}
        if url.startswith("https://aiplatform.googleapis.com/v1beta1/publishers/"):
            # The global publisher-model listing, billed to the project in the header; two pages for google.
            if headers.get("x-goog-user-project") in self.forbidden:
                return 403, {"error": {"code": 403, "message": "Permission 'aiplatform.publisherModels.list' denied", "status": "PERMISSION_DENIED"}}
            publisher = url.split("/publishers/")[1].split("/")[0]
            if publisher == "google":
                if "pageToken=" in url:
                    return 200, {"publisherModels": VERTEX_GOOGLE_PAGE2}
                return 200, {"publisherModels": VERTEX_GOOGLE_PAGE1, "nextPageToken": "g-2"}
            if publisher == "anthropic":
                return 200, {"publisherModels": VERTEX_ANTHROPIC}
            return 200, {"publisherModels": []}
        if "aiplatform.googleapis.com/v1/projects/" in url and url.split("?")[0].endswith("/models"):
            location = url.split("/locations/")[1].split("/")[0]
            if location in self.vertex_forbidden:
                return 403, {"error": {"code": 403, "message": "Permission 'aiplatform.models.list' denied", "status": "PERMISSION_DENIED"}}
            return 200, {}  # a project with no models of its own answers an empty page
        if "/v1/projects/" in url:
            pid = url.rsplit("/", 1)[1]
            if pid in self.forbidden:
                return 403, {"error": {"code": 403, "message": "The caller does not have permission", "status": "PERMISSION_DENIED"}}
            return 200, {"projectId": pid, "projectNumber": "123456789012", "name": pid, "lifecycleState": "ACTIVE"}
        if "/v3/projects:search" in url:
            # Every project bab may see, two pages: the parent's two (one deleted) and the sub-folder's.
            if "pageToken=" in url:
                return 200, {"projects": [{"name": "projects/999", "projectId": "old-project", "displayName": "Old", "state": "DELETE_REQUESTED", "parent": "folders/123"},
                                          {"name": "projects/222", "projectId": "locked-project", "displayName": "Locked", "state": "ACTIVE", "parent": "folders/123"},
                                          {"name": "projects/777000111", "projectId": "nested-project", "displayName": "Nested", "state": "ACTIVE", "parent": "folders/777"},
                                          {"name": "projects/555", "projectId": "elsewhere-project", "displayName": "Elsewhere", "state": "ACTIVE", "parent": "folders/555"}]}
            return 200, {"projects": [{"name": "projects/123456789012", "projectId": "example-project", "displayName": "Example", "state": "ACTIVE", "parent": "folders/123"}],
                         "nextPageToken": "page-2"}
        if "/v3/folders:search" in url:
            # Dev under the organization, a deleted folder under Dev, and a folder under another organization.
            return 200, {"folders": [{"name": "folders/777", "displayName": "Dev", "state": "ACTIVE", "parent": "folders/123"},
                                     {"name": "folders/778", "displayName": "Gone", "state": "DELETE_REQUESTED", "parent": "folders/777"},
                                     {"name": "folders/555", "displayName": "Other", "state": "ACTIVE", "parent": "organizations/999"}]}
        if "/v3/projects?parent=" in url:
            parent = url.split("parent=")[1].split("&")[0]
            if parent == "folders/777":
                # The one sub-folder's project: two levels under the connected parent.
                return 200, {"projects": [{"name": "projects/777000111", "projectId": "nested-project", "displayName": "Nested",
                                           "state": "ACTIVE", "parent": parent}]}
            if parent == "folders/778":
                return 200, {"projects": []}
            if "pageToken=" in url:
                return 200, {"projects": [{"name": "projects/999", "projectId": "old-project", "displayName": "Old", "state": "DELETE_REQUESTED", "parent": parent},
                                          {"name": "projects/222", "projectId": "locked-project", "displayName": "Locked", "state": "ACTIVE", "parent": parent}]}
            return 200, {"projects": [{"name": "projects/123456789012", "projectId": "example-project", "displayName": "Example", "state": "ACTIVE", "parent": parent}],
                         "nextPageToken": "page-2"}
        if "/v3/folders?parent=" in url:
            # The connected parent holds one folder, Dev, which holds a deleted folder and no more.
            parent = url.split("parent=")[1].split("&")[0]
            if parent == "folders/777":
                return 200, {"folders": [{"name": "folders/778", "displayName": "Gone", "state": "DELETE_REQUESTED", "parent": parent}]}
            if parent.startswith("folders/77"):
                return 200, {"folders": []}
            return 200, {"folders": [{"name": "folders/777", "displayName": "Dev", "state": "ACTIVE", "parent": parent}]}
        return 405, {}


# ---- captured shapes for model discovery --------------------------------------------
# Vertex AI's publisher-model rows as the global v1beta1 endpoint lists them (name, versionId,
# launchStage, supportedActions); Bedrock's modelSummaries and inferenceProfileSummaries.
# Shapes are the vendors'; the rows are a representative cut, not today's full list.


def _vertex(publisher: str, name: str, stage: str, *actions: str, version: str = "001") -> dict:
    return {"name": f"publishers/{publisher}/models/{name}", "versionId": version, "launchStage": stage,
            "openSourceCategory": "PROPRIETARY",
            "supportedActions": {a: {} for a in actions}}


STUDIO, TUNE, NOTEBOOK, DEPLOY = "openGenerationAiStudio", "openPromptTuningPipeline", "openNotebook", "deploy"
VERTEX_GOOGLE_PAGE1 = [
    _vertex("google", "gemini-2.5-pro", "GA"),  # current Gemini rows list no supportedActions at all
    _vertex("google", "gemini-2.5-flash", "GA"),
    _vertex("google", "gemini-3.5-transcribe", "GA"),
    _vertex("google", "gemini-nano-banana-2.1", "GA"),  # image
    _vertex("google", "gemini-3-pro-preview", "PUBLIC_PREVIEW", STUDIO),  # the family has GA rows: dropped
    _vertex("google", "gemini-1.5-pro", "DEPRECATED", STUDIO),
    _vertex("google", "gemini-live-2.5-flash-native-audio", "GA"),
    _vertex("google", "gemini-2.5-flash-preview-tts", "GA", STUDIO),  # speech
    _vertex("google", "text-embedding-005", "GA", NOTEBOOK),
    _vertex("google", "multimodalembedding", "GA", NOTEBOOK),
    _vertex("google", "imagen-4.0-generate-001", "GA", STUDIO),
    _vertex("google", "veo-3.0-generate-001", "GA", STUDIO),
    _vertex("google", "text-bison", "GA", STUDIO),
    _vertex("google", "gemma-3-27b-it", "GA", DEPLOY, NOTEBOOK),  # deploy-only: not a model the room can call
]
VERTEX_GOOGLE_PAGE2 = [
    _vertex("google", "gemini-2.0-flash-001", "GA", STUDIO, TUNE),
    _vertex("google", "gemini-2.5-pro", "GA", STUDIO),  # listed twice across pages: once in the answer
    _vertex("google", "learnlm-2.0-flash-experimental", "EXPERIMENTAL", STUDIO),
]
VERTEX_ANTHROPIC = [
    _vertex("anthropic", "claude-sonnet-4-6", "GA", STUDIO),
    _vertex("anthropic", "claude-opus-4-1", "GA", STUDIO),
    _vertex("anthropic", "claude-3-5-sonnet-v2", "GA", STUDIO),
    _vertex("anthropic", "claude-haiku-4-5-preview", "PUBLIC_PREVIEW", STUDIO),
]


def _bedrock(model_id: str, name: str, provider: str, *kinds: str, outputs=("TEXT",), status="ACTIVE") -> dict:
    return {"modelArn": f"arn:aws:bedrock:us-east-1::foundation-model/{model_id}", "modelId": model_id,
            "modelName": name, "providerName": provider, "inputModalities": ["TEXT"],
            "outputModalities": list(outputs), "responseStreamingSupported": True,
            "customizationsSupported": [], "inferenceTypesSupported": list(kinds),
            "modelLifecycle": {"status": status}}


def _profile(pid: str, *model_ids: str, kind="SYSTEM_DEFINED", status="ACTIVE") -> dict:
    return {"inferenceProfileId": pid, "inferenceProfileName": pid, "type": kind, "status": status,
            "inferenceProfileArn": f"arn:aws:bedrock:us-east-1:123456789012:inference-profile/{pid}",
            "models": [{"modelArn": f"arn:aws:bedrock:{r}::foundation-model/{m}"}
                       for m in model_ids for r in ("us-east-1", "us-west-2")]}


BEDROCK_MODELS = [
    _bedrock("anthropic.claude-sonnet-4-5-20250929-v1:0", "Claude Sonnet 4.5", "Anthropic", "INFERENCE_PROFILE"),
    _bedrock("anthropic.claude-3-haiku-20240307-v1:0", "Claude 3 Haiku", "Anthropic", "ON_DEMAND", "INFERENCE_PROFILE"),
    _bedrock("anthropic.claude-3-5-sonnet-20240620-v1:0:200k", "Claude 3.5 Sonnet", "Anthropic", "PROVISIONED"),
    _bedrock("anthropic.claude-v2", "Claude", "Anthropic", "ON_DEMAND", status="LEGACY"),
    _bedrock("amazon.nova-pro-v1:0", "Nova Pro", "Amazon", "INFERENCE_PROFILE"),
    _bedrock("amazon.nova-canvas-v1:0", "Nova Canvas", "Amazon", "ON_DEMAND", outputs=("IMAGE",)),
    _bedrock("amazon.nova-sonic-v1:0", "Nova Sonic", "Amazon", "ON_DEMAND", outputs=("SPEECH", "TEXT")),
    _bedrock("amazon.titan-embed-text-v2:0", "Titan Text Embeddings V2", "Amazon", "ON_DEMAND", outputs=("EMBEDDING",)),
    _bedrock("amazon.titan-text-express-v1", "Titan Text G1 - Express", "Amazon", "ON_DEMAND"),
    _bedrock("cohere.rerank-v3-5:0", "Rerank 3.5", "Cohere", "ON_DEMAND"),
    _bedrock("meta.llama3-3-70b-instruct-v1:0", "Llama 3.3 70B Instruct", "Meta", "INFERENCE_PROFILE"),  # no profile here
    _bedrock("deepseek.r1-v1:0", "DeepSeek-R1", "DeepSeek", "INFERENCE_PROFILE"),
    _bedrock("mistral.pixtral-large-2502-v1:0", "Pixtral Large (25.02)", "Mistral AI", "INFERENCE_PROFILE"),
]
BEDROCK_PROFILES = [
    _profile("us.anthropic.claude-sonnet-4-5-20250929-v1:0", "anthropic.claude-sonnet-4-5-20250929-v1:0"),
    _profile("global.anthropic.claude-sonnet-4-5-20250929-v1:0", "anthropic.claude-sonnet-4-5-20250929-v1:0"),
    _profile("eu.anthropic.claude-sonnet-4-5-20250929-v1:0", "anthropic.claude-sonnet-4-5-20250929-v1:0"),
    _profile("us.anthropic.claude-3-haiku-20240307-v1:0", "anthropic.claude-3-haiku-20240307-v1:0"),
    _profile("us.amazon.nova-pro-v1:0", "amazon.nova-pro-v1:0"),
    _profile("us.deepseek.r1-v1:0", "deepseek.r1-v1:0"),
    _profile("global.mistral.pixtral-large-2502-v1:0", "mistral.pixtral-large-2502-v1:0"),
    _profile("my-app-profile", "amazon.nova-pro-v1:0", kind="APPLICATION"),
]

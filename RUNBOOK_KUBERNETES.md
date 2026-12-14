# Runbook 2 — Deployment to Kubernetes

Two stages with the same manifests (Kustomize):

* **Part A — Docker Desktop Kubernetes**: rehearse locally with in-cluster Postgres and Redis.
* **Part B — AWS EKS (ap-south-1, Mumbai)**: production, with RDS, ElastiCache, ALB + ACM TLS, EFS and IRSA.

```
deployment/kustomize/
├── base/                       namespace (Pod Security "restricted"), API Deployment (non-root, read-only FS, no SA token),
│                               Service, HPA, PDB, drop-folder PVC, OpenSearch StatefulSet,
│                               default-deny NetworkPolicies, ConfigMaps (settings + IAM/ABAC/pricing files)
├── components/in-cluster-data/ Postgres StatefulSet + Redis (only for clusters without managed services)
└── overlays/
    ├── docker-desktop/         1 replica, NodePort 30080, local image, small OpenSearch
    └── eks/                    ECR image, IRSA, ALB Ingress + TLS, gp3 / EFS storage, HSTS
```

Secrets are **never** committed: they are created from `deployment/kustomize/secrets.env` (git-ignored) or
from AWS Secrets Manager.

---

## Part A — Docker Desktop Kubernetes

### A1. Enable Kubernetes
Docker Desktop → **Settings → Kubernetes → Enable Kubernetes** → Apply. Then:

```powershell
kubectl config use-context docker-desktop
kubectl get nodes          # 1 node, Ready
```
(No `vm.max_map_count` tuning needed on Kubernetes: OpenSearch runs with `node.store.allow_mmap=false`.)

### A2. Build the image (Docker Desktop's Kubernetes uses the local image store)
```powershell
cd C:\work\GSaralCloud_RAG_Framework
docker build -t gsaralcloud-rag-api:local .
```

### A3. Sync framework config into the Kustomize base
```powershell
make k8s-sync-config
# without make:
Copy-Item config\iam\seed.yaml, config\iam\abac_policies.yaml, config\finops\pricing.yaml deployment\kustomize\base\files\
```

### A4. Namespace + secret
```powershell
kubectl apply -f deployment\kustomize\base\namespace.yaml
Copy-Item deployment\kustomize\secrets.example.env deployment\kustomize\secrets.env
# edit secrets.env:
#   IAM__JWT_SECRET            = 48-byte random (python -c "import secrets;print(secrets.token_urlsafe(48))")
#   IAM__SEED_DEFAULT_PASSWORD = first-login password for M001/G001…
#   LOCAL_PG_PASSWORD          = a strong password, and use the SAME value inside POSTGRES_DATABASE_URL
#   OPENAI_API_KEY, JINA_API_KEY, DOMAIN__*
kubectl -n gsaral-rag create secret generic gsaral-rag-secrets --from-env-file=deployment\kustomize\secrets.env
```

The overlay runs with `ENVIRONMENT=staging`, so the API refuses to start with a weak JWT secret or a SQLite IAM store.

### A5. Deploy
```powershell
kubectl kustomize deployment\kustomize\overlays\docker-desktop | more     # review
kubectl apply -k deployment\kustomize\overlays\docker-desktop
kubectl -n gsaral-rag get pods -w
```
Order of readiness: `postgres-0`, `redis-…`, `opensearch-0` (≈1 min), then `rag-api-…` (its init container waits for OpenSearch).

### A6. Use it
* Admin console: **http://localhost:30080/admin** → sign in as **M001** with `IAM__SEED_DEFAULT_PASSWORD` → change password.
* API docs (enabled on this overlay): http://localhost:30080/docs
* Then follow Runbook 1, §5–§7, for data loading, isolation tests and FinOps.

**Drop-folder ingestion in Kubernetes** (the PVC is mounted at `/app/data/client_drop`):
```powershell
$pod = kubectl -n gsaral-rag get pod -l app=rag-api -o jsonpath="{.items[0].metadata.name}"
kubectl -n gsaral-rag exec $pod -- mkdir -p /app/data/client_drop/GOLD
kubectl -n gsaral-rag cp C:\data\gold\wealth_policy.pdf "${pod}:/app/data/client_drop/GOLD/wealth_policy.pdf"
# then Admin → Upload data → GOLD → "Sync pre-defined drop folder"
```

### A7. Update / roll back / remove
```powershell
docker build -t gsaralcloud-rag-api:local . ; kubectl -n gsaral-rag rollout restart deploy/rag-api
kubectl -n gsaral-rag rollout undo deploy/rag-api
kubectl delete -k deployment\kustomize\overlays\docker-desktop        # PVCs (data) remain
kubectl delete namespace gsaral-rag                                    # removes everything incl. data
```

> NetworkPolicies are applied but **not enforced** by Docker Desktop's network plugin. They are enforced on EKS (Part B, step B2).

**Troubleshooting (Docker Desktop K8s)**

| Symptom | Fix |
|---|---|
| Pod rejected: `violates PodSecurity "restricted"` | You added a workload without `runAsNonRoot` / `seccompProfile` / `drop: [ALL]`; fix its securityContext |
| `postgres-0` CrashLoop: `could not change permissions of directory` | `kubectl delete pvc pgdata-postgres-0 -n gsaral-rag` and retry. If it persists on your Docker Desktop version, use the compose stack's Postgres (`POSTGRES_DATABASE_URL=…@host.docker.internal:5432/rag_db`) and drop the `in-cluster-data` component |
| `rag-api` stuck in `Init:0/1` | OpenSearch not ready yet: `kubectl -n gsaral-rag logs opensearch-0` |
| `rag-api` CrashLoop with `Insecure configuration` | Set a ≥32-character `IAM__JWT_SECRET` in the secret (staging/production guard) |
| `ErrImageNeverPull` | Build the image first (`docker build -t gsaralcloud-rag-api:local .`) |

---

## Part B — AWS EKS (production)

### B0. Tools and conventions
`aws` CLI v2, `eksctl`, `kubectl` ≥ 1.29, `helm` 3, Docker. Region `ap-south-1`.
Replace `<ACCOUNT_ID>`, `<client-domain>` and `<CERT_ID>` everywhere below.

```bash
export AWS_REGION=ap-south-1 ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export CLUSTER=gsaral-rag
```

### B1. Cluster
```bash
eksctl create cluster --name $CLUSTER --region $AWS_REGION --version 1.31 \
  --nodegroup-name workers --node-type t3.xlarge --nodes 2 --nodes-min 2 --nodes-max 4 \
  --managed --with-oidc --node-private-networking
```
Sizing: the API needs ~3 GiB per pod (PyTorch/Docling) and OpenSearch 2–3 GiB. Two `t3.xlarge` nodes
(4 vCPU / 16 GiB) fit 2 API pods + OpenSearch. Add the cluster autoscaler or Karpenter for growth.

### B2. Cluster add-ons
```bash
# EBS CSI (OpenSearch volumes) and VPC CNI with NetworkPolicy enforcement (zero trust)
eksctl create addon --cluster $CLUSTER --name aws-ebs-csi-driver --force
aws eks update-addon --cluster-name $CLUSTER --addon-name vpc-cni \
  --configuration-values '{"enableNetworkPolicy":"true"}'

# gp3 StorageClass
cat <<'EOF' | kubectl apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: gp3}
provisioner: ebs.csi.aws.com
parameters: {type: gp3, encrypted: "true"}
volumeBindingMode: WaitForFirstConsumer
allowVolumeExpansion: true
EOF

# EFS (ReadWriteMany drop folder shared by all API pods)
eksctl create addon --cluster $CLUSTER --name aws-efs-csi-driver --force
#   create an encrypted EFS file system + mount targets in the node subnets (SG: NFS 2049 from node SG), then:
cat <<'EOF' | kubectl apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: efs-sc}
provisioner: efs.csi.aws.com
parameters: {provisioningMode: efs-ap, fileSystemId: <EFS_ID>, directoryPerms: "700"}
EOF

# metrics-server (HPA) and AWS Load Balancer Controller (ALB Ingress)
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/latest/download/components.yaml
#   follow AWS docs to create the LBC IAM policy + IRSA service account, then:
helm repo add eks https://aws.github.io/eks-charts
helm install aws-load-balancer-controller eks/aws-load-balancer-controller -n kube-system \
  --set clusterName=$CLUSTER --set serviceAccount.create=false --set serviceAccount.name=aws-load-balancer-controller
```
Not using S3 for drops? You can keep EFS, or switch `client-drop` to S3 by setting `INGESTION__S3_BUCKET` (then the PVC is just a scratch area).

### B3. Managed data services (private subnets, same VPC)
* **RDS PostgreSQL 16**: Multi-AZ, encryption at rest, SG inbound 5432 from the node SG only. Database `rag_db`.
  `POSTGRES_DATABASE_URL=postgresql+psycopg2://<user>:<pwd>@<rds-endpoint>:5432/rag_db?sslmode=require`
* **ElastiCache Redis 7**: in-transit encryption + AUTH token. `REDIS__URL=rediss://:<token>@<primary-endpoint>:6379`
* (Optional) **Amazon OpenSearch Service** instead of the in-cluster StatefulSet for HA, snapshots and fine-grained
  access control. Set `OPENSEARCH__HOST` and remove `opensearch.yaml` from the base.

### B4. Image to ECR
```bash
aws ecr create-repository --repository-name gsaralcloud/rag-api --image-scanning-configuration scanOnPush=true
aws ecr get-login-password | docker login --username AWS --password-stdin $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com
docker build --platform linux/amd64 -t $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/gsaralcloud/rag-api:0.2.0 .
docker push $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/gsaralcloud/rag-api:0.2.0
```

### B5. IRSA role for the API (no static AWS keys in pods)
Permissions, only what is used:
* `bedrock:InvokeModel`, `bedrock:ApplyGuardrail` when `PROVIDER=bedrock` (see `bedrock-policy.json`)
* `s3:GetObject`, `s3:ListBucket` on the drop bucket/prefix when `INGESTION__S3_BUCKET` is set
```bash
eksctl create iamserviceaccount --cluster $CLUSTER --namespace gsaral-rag --name rag-api-sa \
  --role-name gsaral-rag-api-irsa --role-only --attach-policy-arn arn:aws:iam::$ACCOUNT_ID:policy/<your-policy> --approve
```
(`--role-only`: Kustomize owns the ServiceAccount; the `eks` overlay adds the role annotation.)

### B6. Secrets
Production values. The overlay sets `ENVIRONMENT=production`, so the API refuses a weak JWT secret or a SQLite IAM store.
```bash
kubectl apply -f deployment/kustomize/base/namespace.yaml
cp deployment/kustomize/secrets.example.env deployment/kustomize/secrets.env    # fill: RDS/ElastiCache URLs, keys, JWT secret, seed pwd, OIDC
kubectl -n gsaral-rag create secret generic gsaral-rag-secrets --from-env-file=deployment/kustomize/secrets.env
shred -u deployment/kustomize/secrets.env      # don't leave it on disk
```
Recommended instead: store the values in **AWS Secrets Manager** and sync them with the External Secrets
Operator into a Secret named `gsaral-rag-secrets`.

### B7. Configure and deploy
1. Edit `deployment/kustomize/overlays/eks/kustomization.yaml` and `ingress.yaml`: `<ACCOUNT_ID>`, `<client-domain>`,
   `<CERT_ID>` (ACM certificate for `rag.<client-domain>` in ap-south-1). Optionally uncomment the WAF ACL.
2. Sync config and deploy:
```bash
make k8s-sync-config
kubectl kustomize deployment/kustomize/overlays/eks > /tmp/rendered.yaml && less /tmp/rendered.yaml
kubectl apply -k deployment/kustomize/overlays/eks
kubectl -n gsaral-rag get pods,ingress -w
```
3. DNS: point `rag.<client-domain>` (Route 53 alias / CNAME) at the ALB hostname shown by `kubectl -n gsaral-rag get ingress`.

### B8. Post-deploy verification
```bash
curl -s https://rag.<client-domain>/api/v1/health                   # {"status":"ok"...}; messages are generic outside dev
curl -s -o /dev/null -w "%{http_code}\n" -X POST https://rag.<client-domain>/api/v1/ask   # 401 (zero trust)
curl -sI https://rag.<client-domain>/admin/ | grep -i -E "strict-transport|content-security"
```
* Sign in as **M001** (seed password) → change password → run the acceptance tests from Runbook 1 §6.
* Verify NetworkPolicies, e.g. OpenSearch must be unreachable from a non-API pod:
  `kubectl -n gsaral-rag run np-test --rm -it --image=busybox:1.36 -- wget -qO- -T 3 http://opensearch:9200` → **times out**.

### B9. SSO (Microsoft Entra ID example)
1. Entra → App registrations → New: redirect URI `https://rag.<client-domain>/api/v1/auth/sso/callback`; create a client secret;
   Token configuration → add the **groups** claim (security groups, ID + access token).
2. Secret values: `OIDC__ENABLED=true`, `OIDC__PROVIDER_NAME=entra`, `OIDC__ISSUER=https://login.microsoftonline.com/<tenant>/v2.0`,
   `OIDC__CLIENT_ID`, `OIDC__CLIENT_SECRET`, `OIDC__ALLOWED_EMAIL_DOMAINS=<client-domain>`.
   (`OIDC__REDIRECT_URI` comes from the overlay.) Then roll the pods: `kubectl -n gsaral-rag rollout restart deploy/rag-api`.
3. Admin → Groups: set each group's **IdP group** to the Entra group object ID (GoldenAdmin, GoldenUser …).
4. Convert dummy users to real people (Users → *Convert to SSO*), test, then set `IAM__ALLOW_LOCAL_LOGIN=false`
   and **remove `IAM__SEED_DEFAULT_PASSWORD`** from the secret. Keep M001 as a vaulted break-glass account.

### B10. Day-2 operations
| Task | Command / action |
|---|---|
| Release | build & push `:0.2.x` → `cd deployment/kustomize/overlays/eks && kustomize edit set image gsaralcloud-rag-api=…:0.2.x` → `kubectl apply -k .` |
| Roll back | `kubectl -n gsaral-rag rollout undo deploy/rag-api` |
| Scale | HPA 2–6 pods on CPU 70%; change in `base/api-hpa.yaml` |
| Policy / seed / price change | edit `config/**` → `make k8s-sync-config` → `kubectl apply -k …` (the ConfigMap hash triggers a rollout) |
| Backups | RDS automated snapshots (IAM, audit, FinOps ledger); OpenSearch snapshots to S3 (or re-ingest from the drop bucket) |
| Monitoring | `docs/grafana_integration.md` (base project) + Admin → FinOps / Audit; alert on 5xx, 402 and 429 rates |
| Rotate JWT secret | update the secret → restart pods (all sessions end; users sign in again) |
| Cost | Admin → FinOps → *How to reduce cost*; OpenCost in Grafana for infrastructure |

### B11. Teardown
```bash
kubectl delete -k deployment/kustomize/overlays/eks
eksctl delete cluster --name $CLUSTER --region $AWS_REGION
# then delete RDS, ElastiCache, EFS, ECR repo and the ACM certificate if no longer needed
```

---

## Security checklist (production)
- [ ] `ENVIRONMENT=production`, 48-byte `IAM__JWT_SECRET`, from Secrets Manager
- [ ] TLS at the ALB (TLS 1.2+/1.3 policy), HSTS on, optional WAF with the OWASP core rule set
- [ ] VPC CNI NetworkPolicy enforcement on; default-deny verified (B8)
- [ ] RDS + ElastiCache encrypted, private, SG-restricted; OpenSearch reachable only from API pods
- [ ] SSO on, local login off, seed password removed, M001 break-glass vaulted
- [ ] `IAM__EXPOSE_DOCS=false`; Langfuse disabled or self-hosted (data residency)
- [ ] ABAC network policy (`admin-from-corporate-network`) enabled with your CIDRs
- [ ] Budgets set for every subscription; `FINOPS__ENFORCEMENT=hard`
- [ ] ECR scan-on-push findings reviewed; image tag pinned (no `latest`)

"""Flask web UI: upload (file + expected SHA-256), status lists, downloads
and Ed25519 attestation issuance.

Only artifacts whose confirmed status is ``passed`` can be downloaded or get
an attestation. Uploads are persisted (file + DB row in ``pending``) before
any queue interaction; the reconciler thread guarantees eventual dispatch
even when Redis is down or the process restarts.

Attestation issuance re-reads the stored artifact on every new issuance and
re-computes its SHA-256 against the confirmed digest: a missing file, a read
error or changed content all reject the request. Credentials are registered
idempotently (one row per artifact, deterministic signature), so concurrent
duplicate requests receive the exact same document.
"""
from __future__ import annotations

import json
import logging
import os
import uuid
from pathlib import Path

from flask import (Flask, Response, abort, flash, jsonify, redirect,
                   render_template, request, send_file, url_for)
from werkzeug.utils import secure_filename

from . import attestation, checksums, config, db
from .reconciler import Reconciler

log = logging.getLogger("web")


def create_app() -> Flask:
    config.ensure_dirs()
    db.init_db()

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH
    app.secret_key = os.environ.get("FLASK_SECRET", "dev-only-secret")

    reconciler = Reconciler()
    reconciler.start()

    # ------------------------------------------------------------------ #
    @app.errorhandler(413)
    def too_large(_err):
        flash(f"文件超过 {config.MAX_CONTENT_LENGTH // (1024 * 1024)} MiB 限制，"
              "上传未受理。", "error")
        return redirect(url_for("index"))

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/")
    def index():
        groups = {
            "pending": db.list_by_status(db.ST_PENDING)
            + db.list_by_status(db.ST_PROCESSING),
            "passed": db.list_by_status(db.ST_PASSED),
            "failed": db.list_by_status(db.ST_FAILED),
        }
        attested = {
            r["artifact_id"] for r in db.get_conn().execute(
                "SELECT artifact_id FROM attestations"
            ).fetchall()
        }
        return render_template(
            "index.html",
            groups=groups,
            attested=attested,
            limit_mib=config.MAX_CONTENT_LENGTH / (1024 * 1024),
        )

    @app.post("/upload")
    def upload():
        f = request.files.get("file")
        expected = (request.form.get("expected_sha256") or "").strip().lower()
        if f is None or not f.filename:
            flash("未选择文件。", "error")
            return redirect(url_for("index"))
        if not checksums.is_valid_sha256(expected):
            flash("预期 SHA-256 必须是 64 位十六进制字符串。", "error")
            return redirect(url_for("index"))

        original_name = secure_filename(f.filename) or "upload.bin"
        artifact_id = uuid.uuid4().hex
        stored_path = config.STORAGE_DIR / artifact_id


        # Stream to disk first, then create the durable pending DB row.
        # MAX_CONTENT_LENGTH already guarantees <= 2 MiB; Werkzeug aborts
        # with 413 mid-stream if the body is larger.
        f.save(stored_path)
        try:
            db.create_artifact(original_name, stored_path, expected)
        except Exception:
            log.exception("failed to persist upload %s", artifact_id)
            stored_path.unlink(missing_ok=True)
            raise
        log.info("accepted upload %s (%s), pending verification",
                 artifact_id, original_name)
        flash(f"已受理上传 {artifact_id[:8]}…，校验任务将自动派发。", "ok")
        return redirect(url_for("index"))

    @app.get("/artifacts/<artifact_id>/download")
    def download(artifact_id):
        row = db.get_artifact(artifact_id)
        if row is None:
            abort(404)
        # Download eligibility is decided solely by the confirmed DB status.
        if row["status"] != db.ST_PASSED:
            abort(403, description="仅校验通过的文件可下载")
        path = Path(row["stored_path"])
        if not path.is_file():
            # A passed row whose file vanished is an operational incident;
            # never fall back to another artifact.
            log.error("passed artifact %s file missing at %s",
                      artifact_id, path)
            abort(404)
        resp: Response = send_file(
            path, as_attachment=True, download_name=row["original_name"]
        )
        resp.headers["X-Artifact-Id"] = artifact_id
        resp.headers["X-SHA256"] = row["actual_sha256"] or ""
        return resp

    # ------------------------------------------------------------------ #
    # Ed25519 attestations
    # ------------------------------------------------------------------ #
    def _credential_response(envelope: dict) -> Response:
        """Serialize a credential deterministically and send it as a
        download named after the artifact id."""
        body = json.dumps(
            envelope, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, indent=2,
        ).encode("utf-8")
        aid = envelope["claim"]["artifact_id"]
        resp = Response(
            body, mimetype="application/json",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="attestation-{aid}.json"'
                ),
                "X-Artifact-Id": aid,
            },
        )
        return resp

    @app.post("/artifacts/<artifact_id>/attestation")
    def issue_attestation(artifact_id):
        """Issue (once) the Ed25519 credential for a passed artifact.

        Guards, in order:
          1. The artifact exists and is ``passed`` -- pending/processing/
             failed artifacts can never be attested (404/403).
          2. The stored file is re-opened and fully re-read; a missing file or
             any OSError rejects issuance instead of signing stale facts.
          3. The freshly computed SHA-256 must equal the confirmed digest
             (``actual_sha256``), so changed content is never certified.
          4. Registration is a single idempotent transaction; concurrent
             callers share one row and receive the identical document.
        """
        row = db.get_artifact(artifact_id)
        if row is None:
            abort(404)
        if row["status"] != db.ST_PASSED:
            abort(403, description="仅校验通过的制品可签发凭证")

        # Every issuance request re-reads the original file and re-checks the
        # confirmed digest -- including repeated/concurrent requests -- so a
        # missing file, a read error or changed content is always refused.
        path = Path(row["stored_path"])
        try:
            if not path.is_file():
                raise FileNotFoundError(str(path))
            fresh_digest = checksums.sha256_file(str(path))
            size_bytes = path.stat().st_size
        except OSError as exc:
            log.error("attestation refused for %s: file unreadable: %s",
                      artifact_id, exc)
            abort(409, description=(
                "制品文件缺失或读取失败，已拒绝签发；请恢复文件后重试"
            ))
        confirmed = (row["actual_sha256"] or "").strip().lower()
        if fresh_digest != confirmed:
            log.error(
                "attestation refused for %s: content changed "
                "(confirmed=%s current=%s)",
                artifact_id, confirmed, fresh_digest)
            abort(409, description=(
                "制品内容与已确认摘要不一致，已拒绝签发"
            ))

        existing = db.get_attestation(artifact_id)
        if existing is None:
            claim = attestation.build_claim(
                artifact_id=artifact_id,
                original_name=row["original_name"],
                size_bytes=size_bytes,
                sha256_hex=fresh_digest,
            )
            signature = attestation.sign_claim(claim)
            claim_json = attestation.canonical_claim_bytes(claim).decode(
                "utf-8")
            try:
                db.register_attestation(
                    artifact_id, claim_json,
                    attestation.encode_signature(signature),
                    size_bytes, fresh_digest,
                )
            except Exception:
                # Transaction rolled back: no half-registered credential
                # exists, and a retry reproduces the identical signature.
                log.exception("attestation registration failed for %s",
                              artifact_id)
                abort(500, description="凭证登记失败，请重试")
            log.info("attestation issued for artifact %s", artifact_id)
            existing = db.get_attestation(artifact_id)
        else:
            # Deterministic content signing: even if we rebuilt the envelope
            # from scratch just now it would be byte-identical. The registry
            # guarantees one credential per artifact.
            log.info("returning existing attestation for artifact %s",
                     artifact_id)

        claim = json.loads(existing["claim_json"])
        signature = attestation.decode_signature(
            existing["signature_b64"])
        envelope = attestation.build_envelope(claim, signature)
        return _credential_response(envelope)

    @app.get("/artifacts/<artifact_id>/attestation")
    def download_attestation(artifact_id):
        """Download an already-issued credential; never mints one here."""
        row = db.get_artifact(artifact_id)
        if row is None:
            abort(404)
        record = db.get_attestation(artifact_id)
        if record is None:
            abort(404, description="该制品尚未签发凭证")
        claim = json.loads(record["claim_json"])
        signature = attestation.decode_signature(record["signature_b64"])
        envelope = attestation.build_envelope(claim, signature)
        return _credential_response(envelope)

    @app.get("/attestation/key.pem")
    def attestation_public_key():
        """The public key an offline verifier needs. It never changes: the
        private key is generated once on the persistent volume."""
        pem = attestation.get_public_key_pem()
        return Response(
            pem, mimetype="application/x-pem-file",
            headers={
                "Content-Disposition":
                    'attachment; filename="attestation-public-key.pem"'
            },
        )

    @app.get("/attestation/encoding-rules")
    def attestation_encoding_rules():
        """Self-describing encoding specification for offline verification."""
        spec = attestation.encoding_spec()
        spec["public_key_pem_url"] = "/attestation/key.pem"
        return jsonify(spec)

    return app


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app = create_app()
    # waitress gives a production-grade threaded WSGI server; the reconciler
    # runs as its own daemon thread inside this process.
    from waitress import serve
    serve(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")),
          threads=8)


if __name__ == "__main__":
    main()

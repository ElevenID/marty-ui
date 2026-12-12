"""Fixed signed startup transport and verifier, without qualification authority.

The controller may upload one bounded public startup record to its original
owned draft. The active workflow independently verifies the original five
artifact subjects and both grants before accepting those bytes for signing.
The final reader accepts only the exact completed successful workflow run.
Full functional report intake has its own asset name and requires installed
proof and exact invocation validation before releasing any bytes for signing.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import installer_acceptance_startup as startup
import installer_acceptance_v2 as functional
import installer_candidate_dispatch as dispatch
import installer_candidate_receipt_upload as receipt_upload
import installer_candidate_rendezvous as transport
import installer_release as r
import installer_startup_observation as observation
import verify_installer_provenance as provenance
from installer_candidate_authorize import write_exclusive


FUNCTIONAL_NAME = 'installer-acceptance.json'
PAUSED_REBOOT_NAME = 'installer-paused-reboot-observation.json'
SECURITY_SEALED_REBOOT_NAME = 'installer-security-sealed-reboot-observation.json'


class HeldFiles:
    """Private exact file identities, retained across every external verifier.

    Large signed payloads are hashed through retained descriptors, not loaded
    into memory. Parent replacement and same-byte inode replacement both refuse.
    """
    def __init__(self):
        self.files = {}

    @staticmethod
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    @staticmethod
    def identity(fd, maximum, executable):
        info = os.fstat(fd)
        r.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                  and stat.S_IMODE(info.st_mode) == (0o700 if executable else 0o600)
                  and info.st_nlink == 1 and 0 < info.st_size <= maximum,
                  'startup private file ownership, mode, links or bound differ')
        return HeldFiles.stamp(info)

    @staticmethod
    def digest(fd, size):
        result = hashlib.sha256()
        offset = 0
        while offset < size:
            raw = os.pread(fd, min(1024 * 1024, size - offset), offset)
            r.require(bool(raw), 'startup input truncated')
            result.update(raw)
            offset += len(raw)
        r.require(os.pread(fd, 1, offset) == b'', 'startup input grew')
        return result.hexdigest()

    def add(self, path, maximum, *, executable=False):
        path = Path(path)
        r.require(path not in self.files and type(maximum) is int and maximum > 0,
                  'startup held file repeated or unbounded')
        parent = dispatch._directory(path.parent)
        fd = None
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=parent)
            identity = self.identity(fd, maximum, executable)
            digest = self.digest(fd, identity[6])
            r.require(self.identity(fd, maximum, executable) == identity, 'startup input changed while read')
            self.files[path] = (parent, fd, maximum, executable, identity, digest)
            return digest, identity[6]
        except BaseException:
            if fd is not None: os.close(fd)
            os.close(parent)
            raise

    def raw(self, path, maximum):
        item = self.files[Path(path)]
        r.require(item[4][6] <= maximum, 'startup record exceeds read bound')
        raw = os.pread(item[1], maximum + 1, 0)
        r.require(len(raw) == item[4][6] and r.digest(raw) == item[5], 'startup record changed')
        return raw

    def prefix(self, path, size):
        _, fd, maximum, executable, identity, _ = self.files[Path(path)]
        r.require(0 < size <= identity[6], 'verified input prefix exceeds its bound')
        raw = os.pread(fd, size, 0)
        r.require(len(raw) == size and self.identity(fd, maximum, executable) == identity,
                  'verified input changed during the prefix read')
        return raw

    def parent_stamps(self):
        """Capture a no-local-write window, including rename-and-restore ctime."""
        return {path.parent: self.stamp(os.fstat(item[0])) for path,item in self.files.items()}

    def check(self, *, parent_stamps=None):
        for path, (parent, fd, maximum, executable, identity, digest) in self.files.items():
            current_parent = dispatch._directory(path.parent)
            current = None
            try:
                a, b = os.fstat(parent), os.fstat(current_parent)
                r.require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino), 'startup input directory replaced')
                if parent_stamps is not None:
                    r.require(self.stamp(a) == self.stamp(b) == parent_stamps[path.parent],
                              'startup input directory changed during verifier')
                current = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                  dir_fd=current_parent)
                r.require(self.identity(fd, maximum, executable) == identity
                    == self.identity(current, maximum, executable)
                    and self.digest(fd, identity[6]) == digest
                    and self.digest(current, identity[6]) == digest, 'held startup input changed')
            finally:
                if current is not None: os.close(current)
                os.close(current_parent)

    def close(self):
        for parent, fd, *_ in self.files.values():
            os.close(fd); os.close(parent)
        self.files.clear()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def _tools(held, gh, cosign):
    for name, path in (('gh', gh), ('cosign', cosign)):
        r.require(held.add(path, dispatch.TOOLS[name][1], executable=True) == dispatch.TOOLS[name],
                  'startup verifier trust anchor differs')


class AuthenticatedInputs:
    """An actually verified local closure, including retained signed grant bytes."""
    def __init__(self, *, authorization, receipt, inventory, assets, gh, cosign,
                 verifier=provenance.command):
        self.held = HeldFiles()
        self.assets = assets
        try:
            r.require(inventory == assets / 'installer-inventory.json', 'startup inventory layout differs')
            names = {name + suffix for name in dispatch.SUBJECTS for suffix in dispatch.SUFFIXES}
            r.require({path.name for path in assets.iterdir()} == names, 'startup artifact closure differs')
            self.subjects = {}
            self.asset_files = {}
            for name in dispatch.SUBJECTS:
                entries = []
                for suffix in dispatch.SUFFIXES:
                    maximum = 1048576 if suffix else (65536 if name == 'installer-inventory.json'
                                                     else r.ARTIFACT_MAX_BYTES[name])
                    item = self.held.add(assets / (name + suffix), maximum)
                    self.asset_files[name + suffix] = item
                    entries.append(item)
                self.subjects[name] = dict(sha256=entries[0][0], size_bytes=entries[0][1],
                                          signature_sha256=entries[1][0], provenance_sha256=entries[2][0])
            self.pins = {}
            for path, name in ((authorization, 'installer-candidate-authorization.json'),
                               (receipt, 'installer-controller-consumption.json')):
                for suffix in dispatch.SUFFIXES:
                    self.pins[name + suffix] = self.held.add(Path(str(path) + suffix),
                                                            1048576 if suffix else 65536)[0]
            for suffix, key in (('', 'sha256'), ('.sigstore.json', 'signature_sha256'),
                                ('.provenance.jsonl', 'provenance_sha256')):
                self.pins['installer-inventory.json' + suffix] = self.subjects['installer-inventory.json'][key]
            _tools(self.held, gh, cosign)
            self.authorization = self.held.raw(authorization, 65536)
            self.receipt = self.held.raw(receipt, 65536)
            self.inventory = self.held.raw(inventory, 65536)
            self.grant = r.decode(self.authorization)
            self.repository = self.grant['repository']
            self.context = r.candidate_context(self.grant)
            consumed = r.decode(self.receipt)
            self.target = {key: consumed[key] for key in dispatch.TARGET_FIELDS}
            observation.authority(context=self.context, target=self.target, authorization=self.authorization,
                receipt=self.receipt, inventory=self.inventory, pins=self.pins, now=consumed['consumed_at'])
            hosting = r.candidate_hosting.check_file(self.grant, authorization.parent)
            for name, raw in hosting.items():
                path = authorization.parent / name
                self.held.add(path, r.candidate_hosting.MAX_ROOTS_BYTES)
                r.require(self.held.raw(path, r.candidate_hosting.MAX_ROOTS_BYTES) == raw,
                          'startup hosting input changed')
            build = {key: self.grant[key] for key in ('source_sha', 'release_tag', 'build_run_id', 'build_run_attempt')}
            inventory_record = r.verify_inventory_assets(assets, producer_repository=self.repository, **build)
            tier, _ = r.classify_release_tag(self.grant['release_tag'])
            build_workflow = '.github/workflows/nightly-release.yml' if tier == 'nightly' else '.github/workflows/cd.yml'

            def guarded(argv, **kwargs):
                self.check()
                parents = self.held.parent_stamps()
                result = verifier(argv, **kwargs)
                self.held.check(parent_stamps=parents)
                return result

            for path in (authorization, receipt):
                provenance.verify_subject(path, Path(str(path) + '.provenance.jsonl'), gh=gh, cosign=cosign,
                    signature_bundle=Path(str(path) + '.sigstore.json'), workflow=r.acceptance.WORKFLOW,
                    source_sha=self.context['harness_source_sha'], run_id=self.context['run_id'],
                    run_attempt=self.context['run_attempt'], runner=guarded, producer_repository=self.repository)
            for name in dispatch.SUBJECTS:
                provenance.verify_subject(assets / name, assets / (name + '.provenance.jsonl'),
                    gh=gh, cosign=cosign, signature_bundle=assets / (name + '.sigstore.json'),
                    workflow=build_workflow, source_sha=self.grant['source_sha'], run_id=self.grant['build_run_id'],
                    run_attempt=self.grant['build_run_attempt'], runner=guarded, producer_repository=self.repository)
            r.require(r.verify_inventory_assets(assets, producer_repository=self.repository, **build) == inventory_record, 'startup artifact inventory changed')
            self.check()
        except BaseException:
            self.held.close()
            raise

    def bind_report(self, value):
        r.require(value['authority'] == dict(authorization=self.authorization.decode(),
            controller_consumption=self.receipt.decode(), authenticated_evidence_sha256=self.pins),
            'startup returned authority differs from actual verified files')
        is_functional = value['profile'] == functional.FUNCTIONAL_PROFILE
        startup_record = value['startup_evidence'] if is_functional else value
        artifact = r.decode(startup_record['owner_records']['artifacts']['record'].encode())
        r.require(artifact['subjects'] == self.subjects, 'startup artifact proof differs from independent verifier')
        if is_functional and self.context['phase'] == 'published':
            import installer_acceptance_acquisition as acquisition
            prefix = self.held.prefix(self.assets / acquisition.PROVENANCE_SUBJECT, acquisition.INTERRUPTION_LENGTH)
            r.require(r.digest(prefix) == value['pre_dispatch_download_interruption']['partial_sha256'],
                      'download interruption prefix differs from the independently verified operator')

    def check(self): self.held.check()
    def __enter__(self): return self
    def __exit__(self, *_): self.held.close()


class Client(transport.Client):
    """Bounded transport for exact startup and functional report assets."""
    def download_startup(self, asset_id, size):
        return self._download_report(asset_id, size, startup.MAX_BYTES)

    def download_functional(self, asset_id, size):
        return self._download_report(asset_id, size, functional.MAX_REPORT_BYTES)

    def _download_report(self, asset_id, size, limit):
        transport.positive_id(asset_id)
        r.require(type(size) is int and 0 < size <= limit, 'report transport size differs')
        raw = self._read(f'https://api.github.com{transport.READ_REPO}/releases/assets/{asset_id}',
                         binary=True, maximum=size)
        r.require(len(raw) == size, 'report transport size changed')
        return raw

    def upload_startup(self, release_id, raw):
        return self._upload_report(release_id, raw, startup.NAME, startup.MAX_BYTES)

    def upload_functional(self, release_id, raw):
        return self._upload_report(release_id, raw, FUNCTIONAL_NAME, functional.MAX_REPORT_BYTES)

    def _upload_report(self, release_id, raw, name, limit):
        transport.positive_id(release_id)
        r.require(type(raw) is bytes and 0 < len(raw) <= limit, 'installer report upload exceeds bound')
        url = (f'https://uploads.github.com{self.write_repo()}/releases/{release_id}/assets?'
               + urllib.parse.urlencode({'name': name}))
        request = urllib.request.Request(url, data=raw, method='POST', headers={
            'Accept': 'application/vnd.github+json', 'Content-Type': 'application/octet-stream',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'marty-installer-startup',
            'Authorization': 'Bearer ' + self.token})
        try:
            with self.opener.open(request, timeout=20) as response:
                r.require(response.status == 201, 'startup upload status differs')
                answer = response.read(transport.MAX_BYTES + 1)
        except (urllib.error.HTTPError, OSError, urllib.error.URLError):
            raise ValueError('startup upload failed or is uncertain') from None
        return transport.json_bytes(answer)


def _report_asset(item, approved, *, name=startup.NAME, maximum=startup.MAX_BYTES):
    r.require(type(item) is dict and type(item.get('uploader')) is dict, 'startup asset metadata differs')
    actor = item['uploader']
    r.require(type(actor.get('id')) is int and actor['id'] == approved and actor.get('type') == 'User'
        and type(actor.get('login')) is str and actor['login'] and actor['login'] != 'github-actions[bot]',
        'startup uploader differs')
    transport.positive_id(item.get('id'))
    r.require(item.get('name') == name and item.get('state') == 'uploaded'
        and type(item.get('size')) is int and 0 < item['size'] <= maximum
        and type(item.get('digest')) is str and re.fullmatch(r'sha256:[0-9a-f]{64}', item['digest'])
        and all(type(item.get(key)) is str and 0 < len(item[key]) <= 64 for key in ('created_at', 'updated_at')),
        'startup asset metadata differs')
    return {key: item[key] for key in ('id','name','state','size','digest','uploader','created_at','updated_at')}


def asset(items, approved, receipt, *, name=startup.NAME, maximum=startup.MAX_BYTES):
    r.require(type(items) is list and 1 <= len(items) <= 2 and all(type(item) is dict for item in items),
              'startup transport closure differs')
    names = [item.get('name') for item in items]
    r.require(len(set(names)) == len(names) and set(names) in
        ({transport.RECEIPT}, {transport.RECEIPT, name}), 'installer report transport names differ')
    original = transport.receipt_asset([item for item in items if item.get('name') == transport.RECEIPT], approved)
    r.require(original['size'] == len(receipt) and original['digest'] == 'sha256:' + r.digest(receipt),
              'startup original controller receipt changed')
    found = [item for item in items if item.get('name') == name]
    return _report_asset(found[0], approved, name=name, maximum=maximum) if found else None


def _active(client, auth):
    run = client.request('GET', transport.REPO + '/actions/runs/' + str(auth.context['run_id']))
    startup.validate_active_run(run, dict(auth.context, repository=auth.repository))
    return run


def _expected(auth):
    return dict(inventory_bytes=auth.inventory, source_sha=auth.context['source_sha'],
                release_tag=auth.context['release_tag'], phase=auth.context['phase'])


def _descriptor(held, path, auth, approved, harness_source_sha, run_id, run_attempt):
    held.add(path, 65536)
    r.require(all(auth.context[key] == value for key, value in (
        ('harness_source_sha', harness_source_sha), ('run_id', run_id), ('run_attempt', run_attempt))),
        'startup independent invocation differs')
    return transport.bound_descriptor(path, auth.authorization, auth.inventory, auth.context, auth.grant, approved)


def _validated_report(raw, *, run, auth, startup_only):
    if startup_only:
        value = startup.decode(raw)
        startup.validate_active_payload(value, run=run, **_expected(auth))
    else:
        value = r.acceptance.decode_report(raw)
        r.require(value.get('schema') == functional.SCHEMA, 'functional return report schema differs')
        functional.validate_active_functional(value, run=run, producer_repository=auth.repository,
                                              **_expected(auth))
    auth.bind_report(value)
    return value


def _require_controller(client, approved):
    actor = client.whoami()
    r.require(type(actor) is dict and type(actor.get('id')) is int and actor['id'] == approved
              and actor.get('type') == 'User' and type(actor.get('login')) is str and actor['login']
              and actor['login'] != 'github-actions[bot]', 'startup controller identity differs')


def capture_stopped_reboot(*, client, report, authorization, inventory, receipt, descriptor, ledger,
                           output, assets, gh, cosign, harness_source_sha, run_id, run_attempt,
                           controller_user_id, ssh, key, known_hosts, host, user, port, desired_state,
                           prior=None, clock=time.time, verifier=provenance.command, execute=startup.command):
    """Capture one read-only observation from the original signed installation over pinned SSH."""
    r.require(desired_state in ('paused', 'security_sealed'), 'stopped reboot state differs')
    raw_name = desired_state.replace('_', '-') + ('-before-reboot.json' if prior is None else '-after-reboot.json')
    r.require(output.name == raw_name, 'stopped reboot observation filename differs')
    r.require(r.acceptance.matches(host, r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}')
              and r.acceptance.matches(user, r'[a-z_][a-z0-9_-]{0,31}') and user != 'root'
              and type(port) is int and 1 <= port <= 65535, 'stopped reboot SSH target differs')
    dispatch.executable(ssh)
    with AuthenticatedInputs(authorization=authorization, receipt=receipt, inventory=inventory,
                             assets=assets, gh=gh, cosign=cosign, verifier=verifier) as auth, HeldFiles() as held:
        held.add(report, startup.MAX_BYTES)
        for item in (key, known_hosts, ledger):
            held.add(item, 65536)
        if prior is not None:
            held.add(prior, 65536)
        r.require(ledger.name == auth.context['nonce'] + '.json'
                  and held.raw(ledger, 65536) == auth.receipt, 'startup durable consumption differs')
        approved = transport.controller_id(controller_user_id)
        owned_release = _descriptor(held, descriptor, auth, approved, harness_source_sha, run_id, run_attempt)
        endpoint = transport.REPO + '/releases/' + str(owned_release['id'])
        _require_controller(client, approved)
        transport.check_release(client.request('GET', endpoint), owned_release)
        startup_report = _validated_report(held.raw(report, startup.MAX_BYTES), run=_active(client, auth),
                                           auth=auth, startup_only=True)
        scope = startup_report['scope']
        _, roster = startup.stopped_reboot_containers(startup_report)
        deadline = scope['authorized_at'] + 7200
        observed_at = int(clock())
        r.require(startup_report['observed_at'] <= observed_at < deadline, 'stopped reboot observation window expired')
        before = None if prior is None else held.raw(prior, 65536)
        checks = dict(scope=scope, startup_evidence=startup_report, desired_state=desired_state, owned=roster)
        if before is not None:
            startup.stopped_reboot_host(before, observed_at=observed_at, **checks)

        with startup.HarnessSources(harness_source_sha) as sources:
            source = dispatch.verified_harness_script(harness_source_sha, 'installer_host_probe.py')
            home = '/home/' + user
            installation = home + '/marty-install-' + scope['installation_id']
            probe = ['/usr/bin/env', '-i', 'HOME=' + home, 'PATH=/usr/bin:/bin',
                     '/usr/bin/setpriv', '--no-new-privs', '--', '/usr/bin/python3', '-I', '-c', source,
                     '--native-stop-install-dir', installation, '--native-stop-installation-id', scope['installation_id'],
                     '--native-stop-operator-sha256', scope['operator_sha256']]
            for container in roster:
                probe.extend(('--expect-stopped-container', container))
            if before is not None and desired_state == 'security_sealed':
                probe.append('--observe-boot-service')
            sources.check(); auth.check(); held.check()
            _active(client, auth)
            r.require(int(clock()) < deadline, 'stopped reboot observation window expired')
            with tempfile.TemporaryDirectory(prefix='marty-stopped-reboot-controller-') as private:
                raw = execute([str(ssh), *dispatch.ssh_options(key, known_hosts, port), '-T',
                               user + '@' + host, shlex.join(probe)],
                              env={'HOME': private, 'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'},
                              timeout=150, limit=65536)
            observed_at = int(clock())
            r.require(type(raw) is bytes and 0 < len(raw) <= 65536 and observed_at < deadline,
                      'stopped reboot observation bound or window differs')
            after = startup.stopped_reboot_host(raw, observed_at=observed_at, **checks)
            result = raw
            if before is not None:
                result = r.encode(dict(schema='elevenid.installer-stopped-reboot-observation/v1',
                                       before_sha256=r.digest(before), after=after, acceptance=False))
                replay = (startup.paused_reboot_proof if desired_state == 'paused'
                          else startup.security_sealed_reboot_proof)
                replay(dict(before=before.decode(), after=result.decode()), scope=scope,
                       startup_evidence=startup_report, observed_at=observed_at)
            transport.check_release(client.request('GET', endpoint), owned_release)
            _active(client, auth)
            r.require(len(result) <= 65536 and int(clock()) < deadline, 'stopped reboot observation bound or window differs')
            sources.check(); auth.check(); held.check()
            write_exclusive(output, result)
            return r.decode(result)


def record_paused_reboot(**options):
    return _record_stopped_reboot(kind='paused', name=PAUSED_REBOOT_NAME,
                                  derive_proof=startup.paused_reboot_proof, **options)


def record_security_sealed_reboot(**options):
    return _record_stopped_reboot(kind='security-sealed', name=SECURITY_SEALED_REBOOT_NAME,
                                  derive_proof=startup.security_sealed_reboot_proof, **options)


def _record_stopped_reboot(*, kind, name, derive_proof, client, report, before, after, authorization,
                           inventory, receipt, descriptor, ledger, output, assets, gh, cosign,
                           harness_source_sha, run_id, run_attempt, controller_user_id, clock=time.time,
                           verifier=provenance.command):
    """Retain one verified reboot component without uploading an acceptance report."""
    r.require(output.name == name, 'stopped reboot output name differs')
    with AuthenticatedInputs(authorization=authorization, receipt=receipt, inventory=inventory,
                             assets=assets, gh=gh, cosign=cosign, verifier=verifier) as auth, HeldFiles() as held:
        held.add(report, startup.MAX_BYTES)
        for path in (before, after, ledger):
            held.add(path, 65536)
        r.require(ledger.name == auth.context['nonce'] + '.json'
                  and held.raw(ledger, 65536) == auth.receipt, 'startup durable consumption differs')
        approved = transport.controller_id(controller_user_id)
        owned = _descriptor(held, descriptor, auth, approved, harness_source_sha, run_id, run_attempt)
        endpoint = transport.REPO + '/releases/' + str(owned['id'])
        _require_controller(client, approved)
        transport.check_release(client.request('GET', endpoint), owned)
        raw = held.raw(report, startup.MAX_BYTES)
        startup_report = _validated_report(raw, run=_active(client, auth), auth=auth, startup_only=True)
        when = r.decode(auth.receipt)['consumed_at']
        observed_at = int(clock())
        r.require(when <= startup_report['observed_at'] <= observed_at < when + 7200,
                  'stopped reboot observation window expired')
        observations = dict(before=held.raw(before, 65536).decode(), after=held.raw(after, 65536).decode())
        proof = derive_proof(observations, scope=startup_report['scope'],
            startup_evidence=startup_report, observed_at=observed_at)
        transport.check_release(client.request('GET', endpoint), owned)
        _active(client, auth)
        r.require(int(clock()) < when + 7200, 'stopped reboot observation window expired')
        auth.check(); held.check()
        value = dict(schema=f'elevenid.installer-{kind}-reboot-component/v1', acceptance=False,
                     startup_sha256=r.digest(raw), controller_consumption_sha256=r.digest(auth.receipt),
                     context_sha256=r.candidate_context_sha256(auth.context), observed_at=observed_at,
                     proof=proof)
        value[kind.replace('-', '_') + '_reboot_observation'] = observations
        component = r.encode(value)
        r.require(len(component) <= functional.MAX_REPORT_BYTES, 'stopped reboot component exceeds report bound')
        write_exclusive(output, component)
        auth.check(); held.check()
        return value


def receive(**options):
    return _receive(startup_only=True, **options)


def receive_functional(**options):
    return _receive(startup_only=False, **options)


def _receive(*, startup_only, client, authorization, inventory, receipt, descriptor, output, assets, gh,
             cosign, harness_source_sha, run_id, run_attempt, controller_user_id, clock=time.time,
             sleep=time.sleep, verifier=provenance.command):
    name = startup.NAME if startup_only else FUNCTIONAL_NAME
    maximum = startup.MAX_BYTES if startup_only else functional.MAX_REPORT_BYTES
    r.require(output.name == name, 'installer signer output name differs')
    with AuthenticatedInputs(authorization=authorization, receipt=receipt, inventory=inventory,
                             assets=assets, gh=gh, cosign=cosign, verifier=verifier) as auth, HeldFiles() as held:
        approved = transport.controller_id(controller_user_id)
        owned = _descriptor(held, descriptor, auth, approved, harness_source_sha, run_id, run_attempt)
        when = r.decode(auth.receipt)['consumed_at']
        started = int(clock())
        deadline = when + 7200
        r.require(when <= started < deadline, 'startup return window expired')
        _active(client, auth)
        endpoint = transport.REPO + '/releases/' + str(owned['id'])
        if startup_only:
            deadline = min(started + 1800, deadline)
        # Functional cases can span successive native credential renewals.
        # Poll more slowly during their longer, already-bound return window.
        poll_interval = 5 if startup_only else 20

        def selected_asset():
            return asset(client.request('GET', endpoint + '/assets?per_page=100'), approved, auth.receipt,
                         name=name, maximum=maximum)

        while int(clock()) < deadline:
            transport.check_release(client.request('GET', endpoint), owned)
            selected = selected_asset()
            if selected is None:
                sleep(min(poll_interval, max(0, deadline - int(clock()))))
                continue
            download = client.download_startup if startup_only else client.download_functional
            raw = download(selected['id'], selected['size'])
            r.require(len(raw) == selected['size'] and r.digest(raw) == selected['digest'][7:],
                      'installer report transport digest or size differs')
            transport.check_release(client.request('GET', endpoint), owned)
            r.require(selected_asset() == selected, 'installer report asset changed during download')
            value = _validated_report(raw, run=_active(client, auth), auth=auth, startup_only=startup_only)
            if not startup_only and auth.context['phase'] == 'staged':
                import installer_acceptance_acquisition as acquisition
                import installer_candidate_staged_assets as staged
                auth.check(); held.check()
                readback = staged.verify_interruption_archive(client=client, gh=gh, expected=auth.asset_files,
                    **acquisition.staged_interruption_options(auth.inventory, auth.repository))
                recorded = value['pre_dispatch_download_interruption']
                r.require(all(recorded[key] == claim for key, claim in readback.items()),
                          'staged interruption archive differs from independent signer readback')
            r.require(when <= value['observed_at'] <= int(clock()) < deadline, 'startup return timing differs')
            auth.check(); held.check()
            evidence = dict(release_id=owned['id'], receipt_sha256=r.digest(auth.receipt),
                context_sha256=r.candidate_context_sha256(auth.context), controller_user_id=approved,
                verified_at=int(clock()), asset={key: selected[key] for key in
                    ('id','name','size','digest','created_at','updated_at')})
            if startup_only:
                evidence.update(schema='elevenid.installer-startup-transport/v1', startup_sha256=r.digest(raw),
                                installation_ready=False, functional_recovery_qualified=False, load_characterized=False)
            else:
                evidence.update(schema='elevenid.installer-functional-transport/v1', report_sha256=r.digest(raw),
                                phase=auth.context['phase'])
            transport.check_release(client.request('GET', endpoint), owned)
            r.require(selected_asset() == selected, 'installer report asset changed before signing')
            _active(client, auth)
            auth.check(); held.check()
            write_exclusive(Path(str(output) + '.transport.json'), r.encode(evidence))
            write_exclusive(output, raw)
            auth.check(); held.check()
            return value
    raise ValueError('startup return deadline expired' if startup_only else 'functional return deadline expired')


def upload(**options):
    return _upload(startup_only=True, **options)


def upload_functional(**options):
    return _upload(startup_only=False, **options)


def _upload(*, startup_only, client, report, authorization, inventory, receipt, descriptor, ledger, output,
            assets, gh, cosign, harness_source_sha, run_id, run_attempt, controller_user_id, clock=time.time,
            verifier=provenance.command):
    name = startup.NAME if startup_only else FUNCTIONAL_NAME
    maximum = startup.MAX_BYTES if startup_only else functional.MAX_REPORT_BYTES
    r.require(report.name == name, 'installer report upload name differs')
    parent = dispatch._directory(ledger.parent)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        dispatch.registry_unchanged(parent, ledger.parent)
        with AuthenticatedInputs(authorization=authorization, receipt=receipt, inventory=inventory,
                                 assets=assets, gh=gh, cosign=cosign, verifier=verifier) as auth, HeldFiles() as held:
            held.add(report, maximum)
            held.add(ledger, 65536)
            r.require(ledger.name == auth.context['nonce'] + '.json'
                and held.raw(ledger, 65536) == auth.receipt, 'startup durable consumption differs')
            approved = transport.controller_id(controller_user_id)
            owned = _descriptor(held, descriptor, auth, approved, harness_source_sha, run_id, run_attempt)
            raw = held.raw(report, maximum)
            value = _validated_report(raw, run=_active(client, auth), auth=auth, startup_only=startup_only)
            _require_controller(client, approved)
            when = r.decode(auth.receipt)['consumed_at']
            r.require(when <= value['observed_at'] <= int(clock()) < when + 7200, 'startup upload window expired')
            endpoint = transport.REPO + '/releases/' + str(owned['id'])

            def selected_asset():
                return asset(client.request('GET', endpoint + '/assets?per_page=100'), approved, auth.receipt,
                             name=name, maximum=maximum)

            def unchanged():
                auth.check(); held.check(); dispatch.registry_unchanged(parent, ledger.parent)
                transport.check_release(client.request('GET', endpoint), owned)
                r.require(selected_asset() is None, 'installer report draft already has a payload')
                _active(client, auth)
                r.require(int(clock()) < when + 7200, 'installer report upload window expired')

            unchanged()
            nonce = auth.context['nonce']
            kind = 'startup' if startup_only else 'functional'
            other_kind = 'functional' if startup_only else 'startup'
            other_intent = f'{nonce}.{other_kind}.upload-intent.json'
            try:
                os.stat(other_intent, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError('original execution already has a different report upload intent')
            intent = dict(schema=f'elevenid.installer-{kind}-upload/v1', release_id=owned['id'],
                controller_user_id=approved, nonce=nonce, run_id=run_id, run_attempt=run_attempt,
                receipt_sha256=r.digest(auth.receipt), context_sha256=r.candidate_context_sha256(auth.context))
            checksum = r.digest(raw)
            if startup_only:
                intent.update(startup_sha256=checksum, startup_size=len(raw))
            else:
                intent.update(report_sha256=checksum, report_size=len(raw), phase=auth.context['phase'])
            receipt_upload.write_registry_intent(parent, f'{nonce}.{kind}.upload-intent.json', r.encode(intent))
            unchanged()
            post = client.upload_startup if startup_only else client.upload_functional
            get = client.download_startup if startup_only else client.download_functional
            posted = _report_asset(post(owned['id'], raw), approved, name=name, maximum=maximum)
            r.require(posted['size'] == len(raw) and posted['digest'] == 'sha256:' + checksum,
                      'installer report upload response differs')
            transport.check_release(client.request('GET', endpoint), owned)
            r.require(selected_asset() == posted, 'uploaded installer report asset differs')
            r.require(get(posted['id'], posted['size']) == raw, 'uploaded installer report bytes differ')
            transport.check_release(client.request('GET', endpoint), owned)
            r.require(selected_asset() == posted, 'uploaded installer report asset changed')
            auth.check(); held.check(); dispatch.registry_unchanged(parent, ledger.parent)
            result = dict(intent, asset={key: posted[key] for key in
                ('id','name','size','digest','created_at','updated_at')}, verified_at=int(clock()))
            write_exclusive(output, r.encode(result))
            return result
    finally:
        os.close(parent)


def verify_return(*, client, report, signature_bundle, provenance: Path, inventory, gh, cosign,
                  verifier=None):
    # Keep the public CLI's --provenance spelling without shadowing the module.
    import verify_installer_provenance as verification
    verifier = verification.command if verifier is None else verifier
    r.require(report.name == startup.NAME, 'startup return subject name differs')
    with HeldFiles() as held:
        held.add(report, startup.MAX_BYTES)
        for path in (signature_bundle, provenance): held.add(path, 1048576)
        for suffix in dispatch.SUFFIXES:
            held.add(Path(str(inventory) + suffix), 1048576 if suffix else 65536)
        _tools(held, gh, cosign)
        raw = held.raw(report, startup.MAX_BYTES)
        value = startup.decode(raw)
        inv = held.raw(inventory, 65536)
        expected = dict(inventory_bytes=inv, source_sha=value['source_sha'],
                        release_tag=value['release_tag'], phase=value['phase'])

        def completed():
            run = client.request('GET', transport.REPO + '/actions/runs/' + str(value['run_id']))
            return startup.validate_completed_return(value, run=run, **expected)

        def guarded(argv, **kwargs):
            held.check()
            parents = held.parent_stamps()
            result = verifier(argv, **kwargs)
            held.check(parent_stamps=parents)
            return result

        completed()
        auth = r.decode(value['authority']['authorization'].encode())
        tier, _ = r.classify_release_tag(value['release_tag'])
        workflow = '.github/workflows/nightly-release.yml' if tier == 'nightly' else '.github/workflows/cd.yml'
        verification.verify_subject(inventory, Path(str(inventory) + '.provenance.jsonl'),
            gh=gh, cosign=cosign, signature_bundle=Path(str(inventory) + '.sigstore.json'),
            workflow=workflow, source_sha=value['source_sha'], run_id=auth['build_run_id'],
            run_attempt=auth['build_run_attempt'], runner=guarded, producer_repository=value['repository'])
        verification.verify_subject(report, provenance, gh=gh, cosign=cosign, signature_bundle=signature_bundle,
            workflow=r.acceptance.WORKFLOW, source_sha=value['harness_source_sha'], run_id=value['run_id'],
            run_attempt=value['run_attempt'], runner=guarded, producer_repository=value['repository'])
        completed(); held.check()
        return dict(schema='elevenid.installer-startup-return/v1', startup_sha256=r.digest(raw),
            installation_id=value['scope']['installation_id'], engine_id=value['scope']['engine_id'],
            run_id=value['run_id'], run_attempt=value['run_attempt'], profile=value['profile'],
            startup_observed=True, installation_ready=False, functional_recovery_qualified=False,
            load_characterized=False)

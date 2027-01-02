"""Machine-local previous files and the reversible Windows installer transaction."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cux_artifacts_binding as binding
import cux_artifacts_project as project
import cux_artifacts_machine as machine

KIT = Path(__file__).resolve().parents[2]
# Only shipped files replaced since 3.5.34 need historical identities. Both
# editions are distributed independently of their Git history.
PREVIOUS = {
    "AGENTS.md": ("bcd6f0b72b35aebc787c5d825f06dbebcf1ea508d07834a8cc8f679e808dfbf9", "fa13679a0709d39b0abb59cb2a9abef681ca8d7be601af18a29b8987ce3d48d1",),
    "cux-v3/policies/ANTIGRAVITY.md": ("faefc1b8ad5c668c245662837b93aaf08790dbf425d4cf63e205fe1cedaa5463", "f1ba084b98168cc2d83405492b74188f6a877d82750489d8969ea004a8095d3e",),
    "cux-v3/policies/AUDITS.md": ("105e621437358083d1c9449b7f704df6b4d0ef8b2f7f192267c68168144528f3", "c306ddbb597ba36ffb387dcebb851c836416b655b2d330bd6cdebddb1dd03286",),
    "cux-v3/policies/BLOCKERS_AND_ESCALATION.md": ("eab79a901c3f58ba529261871bfd0a12dd067fe82c7ba3a8e07198886978afb5", "56ec69782d4cf248ebe6cd5547239b742178699ddae31a5cb5e37e86ac53db00",),
    "cux-v3/policies/CHECKPOINT.md": ("1a03b1dc4eec783b353b038f57eebb9a8126de11576a63969cd10fa87798a030", "737ea6e7283e035750266a2982b2535ceec8f8075234217c6b2e13e02175cdc0", "7235811f1098ca1c701dc5c3f5a5e30e8374c6bcc13d1a8f76c1e6853ced4893",),
    "cux-v3/policies/CURRENT_TASK_MIGRATION.md": ("14e5f5c85ce810f411ade1f43ff47926b2203f980ca0b5121dd46bf27e2b5c41",),
    "cux-v3/policies/DEV_CENTER_RECONCILIATION.md": ("9ba6b7da69d9db92aad10dc06f939df6e4a06fafb592364ae9a786e0cfc46357",),
    "cux-v3/policies/EFFICIENCY.md": ("dcf870fbe5bb7bfacb6e11ed6ded6ecb235bbc6ac6d2c6c15bc8fd5ecff06985", "de3b7e89612317ec1ad6b0026c732a7e1d5c9efe6520e8635de68c4a05c1821e", "7c396f5c7b70d266333e8ed4ca15e7146760209180491923b2f693b3a3276ecf",),
    "cux-v3/policies/GITHUB_RELEASE.md": ("076816958404f211cc8962ef24df889c1cce666f8cd364345c96a07ae1c43f2c",),
    "cux-v3/policies/PROCESS_LIFECYCLE.md": ("35d7dabf3830cb7133c9bdb273464346e26d9bae0a49cea9653d885208d5990c", "b8dc1314a3e74067f45142f01a67536b4bba98ffb2bad787060174895429840e", "bc7c0c6c894010adae05790b693d7aeecc8a82188e5edb96a3baf61fa7beb72a", "63745f6f9683ecdbd3ddae700b3169b921b43481d7680eead62f6498ad52d8b0",),
    "cux-v3/policies/ROUTING.md": ("a9c7c2ab051996c8a95d9b3df35ee37ca2b1b9f6a95cc934a6301f6f7cb01b26",),
    "cux-v3/policies/TASK_SEPARATION.md": ("c8681a6cca2b243951d41e1da86dbe8c6e54f3c4d9be4d3994f5170810322b96", "fac87fbee757b69e58411e985f3cad6c14e004f6f1578698bd85e5d94cef7b9b", "555c99735b4dc30ce233f18b42e92135aecb8fba935305973a9afeb15b08d433", "a507a1c11189b8703145828ebc38eb30c232c6e6afa971db3d8b50c2a529b79f",),
    "cux-v3/policies/TEST_EXECUTION.md": ("aaa9a846544540e288bd9ad96037bf3ceeb0b99c011ff62926b5f0c49cbcf3ff",),
    "cux-v3/registry.json": ("011d0e8d3c0f0bece02b6cc4994609a6ae746196dbc54c83a0a225875261a733",),
    "cux-v3/templates/CHECKPOINT.md": ("3a041f4eeff73d0e024f7dcf21d3f401319aef4023a3f3ba01122996b45d48e2",),
    "cux-v3/templates/TASK_CARD.md": ("0ef5d805b6f77dd1ca9e1389f7cd540414fb2aea1319dfd06965b3b79d274049",),
    "cux-v3/tools/Cux.Common.ps1": ("3d16ea2bd47d32328e6d9f5d261413ea58659d4e9f7150e9c35c7fcf6f9a52a6",),
    "cux-v3/tools/Cux.ProviderScheduler.psm1": ("0fff3e03cfee1ebd5ad166996bb744d508b4d739146b48b6e0bf49fbec30d050",),
    "cux-v3/tools/cux_artifacts.py": ("9d64bcd7c104a64d689f63476250e7209049a6d343eb4b736e59d42d444edcd9", "ff790a4d27bd9931980b78ceae8993d9de0c55d1beb1268e00b712413a9d8426",),
    "cux-v3/tools/cux_artifacts_binding.py": ("64e04b5b30ce3b696c996f04f7010d2d2e6fb0de590493dd814efa2c3a6f6843", "155e6bb81b3b8f230363304b5f2e23f1119c95d66bdae48b61001031470167cb",),
    "cux-v3/tools/cux_artifacts_binding_core.py": ("81feb5e34729169f3d54b429cb2d470bae324762fb25593b110f39d931a32dc3", "c469194dd7b87128e7db37fc486083fa20d030a72ec34b1d2a25185ddabfd215",),
    "cux-v3/tools/cux_artifacts_git_core.py": ("23a82b596eb99e897254ef7813f74f366eebbefce7b7b08d22a1f55938012d12",),
    "cux-v3/tools/cux_artifacts_install.py": (
        "2dddbf8752294d704abc8688ce7200c3384ecb46d09a382a2afcc13367ee6e33",
        "8e1f34d184421c60fc6a5ebdec164dcdd3aeb6f7fd98954c3fb940bed4e5abd2",
        "f00e4913a3bed5c612e0bd1ffa233c01e2aed92f7968200494581da5de3c596e",
    ),
    "cux-v3/tools/cux_artifacts_migration.py": (
        "8addfc4d4088fbd56ca5f6381e9e2f893d6b8058876b693d08cce78a81a6eeca",
        "18099ba0c69df7f4207125e94eb4dd5b6bbf79e7a658351e7a0574169ebf3b46",
    ),
    "cux-v3/tools/cux_artifacts_project.py": (
        "b008407121f1eed7f64facf75baa21fc61c6f35abda8255f7d4036de9d77f390",
        "4d9def58b02c2437fe2a53dbbd2a212ade3880cb803924373b925361c9a1d448",
    ),
    "cux-v3/tools/cux_routine_client_project_storage.py": ("09b7a87d2a7242f4f338e0d96407a65854e581f6fa08f10970fe9e69321a0c28",),
    "cux-v3/tools/cux_artifacts_telemetry.py": ("c6fc773af308f5caf7133a17da79d7aced68e45e3ff90a37515f0f95e94a8d0a",),
    "cux-v3/tools/cux_existing_successor.py": ("97e583d9add1c5dee21b6025290b85161b043b4331c5ca447b965640572c380d",),
    "cux-v3/tools/cux_handoff.py": ("75d2142772e24f75e15eacb626d515734e3be30f20761a2675fa8a5c3c1c1ca0", "2bd8702b1146682d6b5e6beb54bec431126c7331012b27587b394247d04cfec7", "e33e5770647d3a5aa2ff730d3e4e2061cfb10ae6d592e45258d934535d1f5bc4", "dfd595a2b476f77c2b06c420e3a2a21ae127ce5cafae5322527a50622450ba64",),
    "cux-v3/tools/cux_handoff_store.py": ("2f392529b9c177be623096fb45d1d59b7134bd2dfc1986a5c78903a8e856dbaf",),
    "cux-v3/tools/cux_handoff_direction.py": ("ebd608d61665aa24b08801ac5676066a95212327b7c400359909cf4e53c501c0",),
    "cux-v3/tools/cux_launch.py": ("280de9293992c756c36d58345ee112f531b2e56b5bf4b0d6281e9c65776af5e7",),
    "cux-v3/tools/cux_own_project.py": ("191cc8bb705a8d886cd984adcbafe26ffbf774e4604c001378e904b2a8222b59", "219e21afadfd01f5f3f97b3d9f8d13eeee311166ce2776d711c7b705e472f7ea",),
    "cux-v3/tools/cux_packet.py": ("a9338eb66d2b5a77b671474945ff521fd28d953db0cb9fdca201f31f47c8e640",),
    "cux-v3/tools/cux_project_cli.py": ("03fe4f81ec17db44bba767e2da8a5a58213caf47dd37bb77ecb5cf6563fef65f",),
    "cux-v3/tools/cux_project_routes.py": ("919e79aa1965c065c4eebbfce8fd6a6f9322b727e5afc99794e5f46dfd54ee01",),
    "cux-v3/tools/cux_prompt_hook.py": (
        "3aeb01f5204cf0106b89b63f662cffdeeb8c707b4f27e9995493ac041b8b0154",
        "01b2626909e076985dd6e46795cf02c3c8afdc6b6de0ff941d0b50f7736e6df5",
    ),
    "cux-v3/tools/cux_rotation.py": ("bd3389887ac5a5a8fdebdc9eafaaa4854432336cf9c7a79d2422f6a290f6e8b7",),
    "cux-v3/tools/cux_routine_evidence.py": (
        "ed111f19af1122df8133608f2eb01469ae66d229e294b82db28e34ed912092c9",
        "5912d73db4e7c10f30438dd0ebd270c5067d1e38cabb2299aef8e0c2c98933ef",
    ),
    "cux-v3/tools/cux_runner.py": ("410d54246aaa42f4715fd70ff803301c3a6f1a9ed8e155ead882048ca1292259",),
    "cux-v3/tools/cux_runner_request.py": ("3aa2dc8e3c106105da21a566bdb1a0b402d17fbfd8a3535d565e39fb2431ae5f",),
    "cux-v3/tools/cux_runner_storage.py": ("5d80c64c3aeddd3dc164b07cb78ce563589e10d1f81a9aae4c4ca23a4340b3ba",),
    "cux-v3/tools/cux_stream_guard.py": ("9f8199299e04bfe968df4c313319cc8d4133e67fb4df4839f0af2a9e4d36253b",),
    "cux-v3/tools/cux_stream_guard_zones.py": ("097c8d20785b8ba85914315138127492ce43c4793957055ad0cfb33a82ca4e71",),
    "cux-v3/tools/cux_windows_dpapi.py": ("8660e3ef956e7aac51767adc665114036156f77135a7dd957b9e4a94d8dea249",),
    "cux-v3/tools/cux_zones.py": ("7c4dab96ae2f17f221f139bbbc578571fa7ed73f8382a52163d71ec5d88f0013",),
    "cux-v3/tools/cux_zones_pretool_hook.py": ("90b95ad3a564b251ac2f557894bbee51d19caf81607c92a014396cc21ba4907f",),
    "cux-v3/tools/invoke-antigravity.ps1": ("c54ed9e14954575ee17dd9a5f88ad1723c1e7343231b0d64d741d388ff4083a1",),
    "cux-v3/tools/provider-lease.ps1": ("4a1f0d3d19e0186810fc981d41de955990200206151f482fa00a363d5d609e9c",),
    "cux-v3/tools/record-provider-error.ps1": ("dec77fb7456fca9bf5cd19de4a7a119f3fd31cba82e262c8327a45b9afc99f5b",),
    "skills/antigravity-route/SKILL.md": ("e6def3c21079847f891ed19edf9444309a0118f207e9fd1969b45514195ebadf", "5ee2764ab343d13ac1f19c7ae0d70bb69301dc92572abe55b02180d9bf6966a9",),
    "skills/gemini-routing/SKILL.md": ("75f60c2fc3aa64ab482438d0840f7674b8558dfee026fb8de7229d117c4209d2",),
    "cux-v3/tools/cux_primary.py": ("4a8d138b8c986488447bb0f5298bce0ca4f8a7a4898bfce3a24b1bce6ba7dc68",),
    "cux-v3/tools/cux_routine_client.py": ("196321ad80aa2374ee150e4d1d05f490ba1270578b51a0dc94e4f520035152ba", "447b99d8a5cb78758a5bed228dead2676cd664f162a898d143f73748f40413d9", "5e493be9955af80f131e662cead4349d3bc739e95be9ad5b04a3287d3e4113c8", "94a28e2d1f3c5d0df1fdce95fbeac2d1f702c589ec2295f1ad72db4707e09e77",),
    "cux-v3/tools/cux_routine_client_creation.py": ("d1c47baae9a6fc40ef5140f281000b36e92d76b389f6d20ebcbb3a75901c09c1",),
    "cux-v3/tools/cux_routine_client_device_grants_flow.py": ("604bd2fa678a096a2e61e59fed3463be2104ec3f83850a4bf624539ad94a0911", "0933dc65a2ac2cdfc6b56b110cf0a5df4a7ffc6be6c3edf9ea5d3acef127e03a",),
    "cux-v3/tools/cux_routine_client_device_grants.py": ("2b0f3751d8a0144c664794fab531ad6e2da3b84ca271a84dbb12348ff1470080", "b2d29a976248af194d1e4467fd97c64ceaf93e7f93e59852af85bb3fadf06e99", "c16489fe21fbcdd69321dda6886360af546273c6266a6d1b3ca48d2a50d7acf2", "ae7c9933416ca052d41b89e113944a23ce85636ca12470b41630d62fe3884ff2",),
    "cux-v3/tools/cux_routine_client_device_grants_g8.py": ("6a3da8fd02406d5a7a96b242729c105e04e5ca278efb9ee1d429bcd612360604", "564e650f3e45626075c3006711284f30a85a7ea11e0163ada77a8cfa6b303c85",),
    "cux-v3/tools/cux_routine_client_device_grants_g9.py": ("52f5b54a66139a704f298c381f5280519ac30d87bbfa6d3b3990babc0830080c", "b0fe7085205f6088e4f31a661db8496b635d6dca911855fb86e74b4d8e961191",),
    "cux-v3/tools/cux_routine_client_device_grants_storage.py": ("c95d7a3523ac53f4b772862fd06f48dfbad884903b4e774240008424abde8749", "d664acf0ea5916ac7b963f07459752ee3d0303f3e2d5d79782e63a7b45ac97ed",),
    "cux-v3/tools/cux_routine_evidence_legacy.py": ("231473fc7c32166f8c5a79205c5e339e3fd87f56619a1e3c2d4eefaa91f527cc", "122a34e260a0ef5b026483b2359dc7a8eb4a7df9600c57753a19e0bef208c9ff",),
    "cux-v3/tools/cux_own_project_lessons.py": ("36c3edceadeedcfc9ebf4e57a136658eaaf913ddccfb915ce0eecb001eb82520",),
}


def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def directory(path, create=False):
    """Check all ancestors, including a missing target's nearest parent."""
    for part in (*reversed(path.parents), path):
        info = project._existing_info(part)
        if info is None:
            if not create:
                return False
            project._io_path(part).mkdir(mode=0o700)
            info = project._io_path(part).lstat()
        require(stat.S_ISDIR(info.st_mode) and not project._is_reparse_point(part, info),
                "unsafe installation directory")
    project._require_current_owner(path, info)
    return True


def read(path):
    if not directory(path.parent):
        return None, None
    info = project._existing_info(path)
    if info is None:
        return None, None
    project._require_regular_file(path, info)
    with project._io_path(path).open("rb") as stream:
        require(project._same_file(info, os.fstat(stream.fileno())), "installation target changed")
        data = stream.read()
    return data, stat.S_IMODE(info.st_mode)


def state(path):
    data, mode = read(path)
    return digest(data), mode


def replace(path, expected, data, mode):
    """Replace one checked file. Reconcile both outcomes before returning."""
    directory(path.parent, create=True)
    desired = (digest(data), mode)
    temporary = None
    try:
        require(state(path) == expected, "later edits before replacement")
        if data is None:
            project._io_path(path).unlink()
        else:
            fd, name = tempfile.mkstemp(prefix=".cux-", suffix=".tmp", dir=project._io_path(path.parent))
            temporary = path.parent / Path(name).name
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            project._io_path(temporary).chmod(mode)
            require(state(temporary) == desired and state(path) == expected, "replacement input changed")
            os.replace(project._io_path(temporary), project._io_path(path))
    finally:
        if temporary is not None:
            project._io_path(temporary).unlink(missing_ok=True)
        actual = state(path)
        require(directory(path.parent) and (temporary is None or project._existing_info(temporary) is None),
                "replacement directory cleanup failed")
        require(actual in (expected, desired), "replacement outcome is unknown")
    require(actual == desired, "replacement readback failed")


def target(root, relative):
    return root.joinpath(*project._relative_parts(relative))


def insertion(before, after, offset, old=b""):
    length = len(after) - len(before) + len(old)
    require(length > 0 and after[:offset] + old + after[offset + length:] == before,
            "managed change has no exact inverse")
    return {"offset": offset, "length": length}, old or None


def config_line():
    text = (KIT / "developer-instructions.txt").read_text(encoding="utf-8-sig").strip()
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return ('developer_instructions = "' + escaped + '"\r\n').encode()


def policy_inverse(before, after):
    pattern = rb"<!-- BEGIN CUX_GLOBAL_POLICY_V([23]) -->.*?<!-- END CUX_GLOBAL_POLICY_V\1 -->"
    block = re.search(pattern, before, re.S)
    candidate = (KIT / "AGENTS.md").read_bytes().rstrip(b"\r\n")
    if block is None:
        require(after[len(before):].strip(b"\r\n") == candidate, "unrecognized AGENTS insertion")
        return insertion(before, after, len(before))
    old = block.group()
    require(old == candidate or digest(old + b"\n") in PREVIOUS["AGENTS.md"],
            "unrecognized previous CUX policy")
    return insertion(before, after, block.start(), old)


# Preserve the exact layout of mixed hook files without retaining any personal
# values. Each string/number in this JSON copy references the installed token.
JSON_LEXICAL_TOKEN_RE = re.compile(rb'"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null')


def hook_tokens(after):
    values = JSON_LEXICAL_TOKEN_RE.findall(after)
    for token in tuple(values):
        if b"cux_zones_pretool_hook.py" in token and token.endswith(b' --auto-mode"'):
            values.extend([token[:-13] + b' --mode enforce"', token[:-13] + b' --mode warn"', b'"block"'])
    return values


def hooks_inverse(before, after):
    values = hook_tokens(after)
    index = {value: n for n, value in enumerate(values)}

    def reference(match):
        value = match.group()
        if value not in index and value.startswith(b'"'):
            # JSON encoders can spell the very same string with \u escapes.
            for n, token in enumerate(values):
                if token.startswith(b'"') and json.dumps(json.loads(token)).encode() == value:
                    return b'"u' + str(n).encode() + b'"'
        require(value in index, "hooks.json has no lossless inverse")
        return b'"' + str(index[value]).encode() + b'"'

    return JSON_LEXICAL_TOKEN_RE.sub(reference, before)


def original(change, current, saved):
    if not change["before_sha256"]:
        return None
    if "offset" in change:
        start = change["offset"]
        end = start + change["length"]
        require(0 <= start < end <= len(current), "invalid insertion bounds")
        if change["relative"] == "config.toml":
            require(saved is None and current[start:end] == config_line(), "unrecognized config insertion")
        data = current[:start] + (saved or b"") + current[end:]
    elif change["relative"] == "hooks.json":
        values = hook_tokens(current)

        def restore(match):
            index = match.group()[1:-1]
            if index.startswith(b"u"):
                return json.dumps(json.loads(values[int(index[1:])])).encode()
            return values[int(index)]

        data = JSON_LEXICAL_TOKEN_RE.sub(restore, saved)
    else:
        data = saved
    require(digest(data) == change["before_sha256"], "original bytes cannot be restored")
    return data


def previous(change, before, after):
    relative = change["relative"]
    if relative == "config.toml":
        require(before is not None, "config.toml missing")
        offset = 3 if before.startswith(b"\xef\xbb\xbf") else 0
        require("developer_instructions" not in tomllib.loads(before[offset:].decode()),
                "existing managed config change cannot be reversed")
        return insertion(before, after, offset)
    if before is None:
        return {}, None
    if relative == "AGENTS.md":
        return policy_inverse(before, after)
    if relative == "hooks.json":
        return {}, hooks_inverse(before, after)
    if change["operation"] == "retire":
        # A filename alone is not evidence that an obsolete profile is ours.
        name = Path(relative).stem
        require(re.fullmatch(rb'\s*name\s*=\s*(["\'])' + re.escape(name.encode()) + rb'\1\s*', before),
                "unknown retired profile content")
    else:
        require(digest(before) in PREVIOUS.get(relative, ()), "unrecognized previous CUX asset")
    return {}, before


def inventory():
    manifest = json.loads((KIT / "manifest.json").read_bytes(), object_pairs_hook=binding._unique_pairs)
    assets = {}
    for entry in manifest["files"]:
        path = entry["path"]
        if path.startswith(("cux-v3/", "portable-skills/")) or re.fullmatch(r"agents/cux_v3_[^/]+\.toml", path):
            relative = path.replace("portable-skills/", "skills/", 1) if path.startswith("portable-skills/") else path
            project._relative_parts(relative)
            assets[relative] = (path, entry["sha256"])
    return assets


def prepare(request, home, assets):
    plan = request["plan"]
    require(plan["source_manifest_sha256"] == digest((KIT / "manifest.json").read_bytes()),
            "portable manifest changed")
    changes, writes, saved = [], {}, {}
    seen = set()
    for entry in plan["assets"] + plan["retired_assets"] + plan["bootstrap"]:
        path = Path(entry["target"])
        relative = path.relative_to(home).as_posix()
        require(relative not in seen and target(home, relative) == path, "duplicate or invalid installation path")
        seen.add(relative)
        before, mode = read(path)
        require(digest(before) == entry["before_sha256"], "target changed after preview")
        if relative in assets:
            source, expected = assets[relative]
            require(entry["source"] == source and entry["source_sha256"] == expected, "unlisted installation asset")
            after = target(KIT, source).read_bytes()
            require(digest(after) == expected, "source changed after preview")
            if relative == "cux-v3/registry.json":
                after = request["registry"].encode()
        elif relative in request["retired"]:
            require(entry["relative"] == relative and entry["operation"] == "retire", "invalid retirement")
            after = None
        elif relative == "config.toml":
            require(before is not None, "config.toml missing")
            after = before
            if entry["after_sha256"] != digest(before):
                offset = 3 if before.startswith(b"\xef\xbb\xbf") else 0
                after = before[:offset] + config_line() + before[offset:]
        elif relative in {"AGENTS.md", "hooks.json"}:
            after = request[relative].encode()
        else:
            raise ValueError("unlisted installation target")
        require(digest(after) == entry["after_sha256"], "output differs from approved plan")
        if before == after:
            continue
        require(mode is None or mode & 0o200 and not mode & 0o7000, "unsupported installation permissions")
        change = {"relative": relative, "operation": "retire" if after is None else "install",
                  "before_sha256": digest(before), "after_sha256": digest(after), "mode": mode}
        inverse, data = previous(change, before, after)
        change.update(inverse)
        if data is not None:
            change["saved_sha256"] = digest(data)
            saved[relative] = data
        require(original(change, after, data) == before, "installation has no exact inverse")
        changes.append(change)
        writes[relative] = after
    require(seen == set(assets) | set(request["retired"]) | {"AGENTS.md", "config.toml", "hooks.json"},
            "installation asset set mismatch")
    return changes, writes, saved


def generations(root):
    if not directory(root):
        return set()
    return {entry.name for entry in project._io_path(root).iterdir()}


def checked_files(folder, changes):
    require(directory(folder), "previous backup is missing")
    expected = {c["relative"]: c["saved_sha256"] for c in changes if "saved_sha256" in c}
    files = {}
    directories = {parent for relative in expected for parent in target(folder, relative).parents if parent != folder}
    pending = [folder]
    while pending:
        parent = pending.pop()
        for item in project._io_path(parent).iterdir():
            path = parent / item.name
            if path in directories:
                require(directory(path), "invalid backup directory")
                pending.append(path)
                continue
            relative = path.relative_to(folder).as_posix()
            require(relative in expected, "unexpected backup file")
            data, mode = read(path)
            require(digest(data) == expected[relative] and mode == FILE_MODE, "backup readback failed")
            files[relative] = data
    require(files.keys() == expected.keys(), "incomplete previous backup")
    return files


FILE_MODE = 0o666 if os.name == "nt" else 0o600


def remove_generation(folder, files):
    # Never recursively delete a tree. Remove exactly the verified files.
    directories = {folder}
    for relative, data in files.items():
        path = target(folder, relative)
        require(state(path) == (digest(data), FILE_MODE), "backup changed during rotation")
        project._io_path(path).unlink()
        while path.parent != folder:
            path = path.parent
            directories.add(path)
    for path in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        project._io_path(path).rmdir()
    require(project._existing_info(folder) is None, "previous backup still present")


def save(ctx, key, journal):
    record = dict(journal, sha256=digest(binding._encode(journal)))
    data = binding._encode(record)
    path = project.atomic_write_project_artifact(ctx, key, data)
    require(project.read_project_artifact(ctx, key) == data, "install journal readback failed")
    return path


def load(ctx, key, root, identity, allowed):
    try:
        journal = json.loads(project.read_project_artifact(ctx, key), object_pairs_hook=binding._unique_pairs)
    except FileNotFoundError:
        require(not generations(root), "install journal missing for existing backup")
        return None, {}
    checksum = journal.pop("sha256")
    require(checksum == digest(binding._encode(journal)) and journal["schema_version"] == 2
            and journal["identity"] == identity and journal["status"] in
            {"installing", "complete", "rolling_back", "rolled_back"}, "invalid install journal")
    tx = journal["transaction"]
    require(re.fullmatch(r"[a-f0-9]{32}", tx) and generations(root) == {tx}, "backup transaction mismatch")
    seen = set()
    for change in journal["changes"]:
        rel = change["relative"]
        require(rel in allowed and rel not in seen and change["operation"] in {"install", "retire"}
                and (change["operation"] == "retire") == (change["after_sha256"] is None)
                and (change["mode"] is None) == (change["before_sha256"] is None)
                and (rel != "config.toml" or ("offset" in change and "saved_sha256" not in change)),
                "invalid install journal target")
        for field in ("before_sha256", "after_sha256", "saved_sha256"):
            if change.get(field) is not None:
                require(re.fullmatch(r"[a-f0-9]{64}", change[field]), "invalid install journal hash")
        seen.add(rel)
    require(0 <= journal["attempted"] <= len(seen), "invalid installation progress")
    return journal, checked_files(root / tx, journal["changes"])


def before_state(change):
    return change["before_sha256"], change["mode"]


def after_state(change):
    return change["after_sha256"], (change["mode"] or FILE_MODE) if change["after_sha256"] else None


def reconcile(home, journal, files, *, mode):
    require(mode in {"installed", "rollback"}, "invalid reconciliation mode")
    needed = {}
    for i, change in enumerate(journal["changes"]):
        rel = change["relative"]
        data, file_mode = read(target(home, rel))
        actual = digest(data), file_mode
        if actual == before_state(change) and mode == "rollback":
            continue
        require(actual == after_state(change) and i < journal["attempted"]
                and journal["status"] != "rolled_back", "rollback refused because later edits exist")
        needed[rel] = original(change, data, files.get(rel))
    return needed


def manual(request, home):
    data = request["template"].encode()
    template = (KIT / "templates/AGENTS.manual-only.md").read_bytes().decode("utf-8-sig")
    require(data == template.replace("{{CUX_KIT_ROOT}}", str(KIT)).encode()
            and digest(data) == request["sha256"], "manual template changed")
    overrides = {}
    for parent in (KIT, home):
        path = parent / "AGENTS.override.md"
        expected = state(path)
        require(expected[0] == request["before"][str(path)], "conflicting AGENTS.override.md")
        if expected[0] != digest(data):
            overrides[path] = expected
    moves = []
    skills = ("antigravity-route", "gemini-routing")
    for rel, (_, sha) in inventory().items():
        if not rel.startswith(tuple(f"skills/{name}/" for name in skills)):
            continue
        src = target(home, rel)
        dst = target(home / "disabled-skills" / "cux-manual-only", rel[7:])
        expected = state(src)
        if expected[0] is not None:
            require(expected[0] == sha and state(dst) == (None, None), "conflicting routing skill")
            moves.append((src, dst, expected))
    for path, expected in overrides.items():
        replace(path, expected, data, expected[1] or FILE_MODE)
    for src, dst, expected in moves:
        directory(dst.parent, create=True)
        require(state(src) == expected and state(dst) == (None, None), "routing skill changed")
        project._io_path(src).rename(project._io_path(dst))
        require(state(src) == (None, None) and state(dst) == expected, "skill move readback failed")
    return {"status": "manual_only", "codex_home": str(home), "override_sha256": digest(data),
            "disabled_skills": skills, "restart_required": True}


def transaction(request):
    action = request["action"]
    home = Path(request["home"])
    require(home.is_absolute() and home != Path(home.anchor) and directory(home), "invalid CODEX_HOME")
    if action == "manual":
        return manual(request, home)
    ctx = project.resolve_project_context()
    require(project._existing_info(home / "AGENTS.override.md") is None, "conflicting AGENTS.override.md")
    root = machine.root(ctx) / "backups" / "windows"
    require(not any(root.is_relative_to(base) or base.is_relative_to(root)
                    for base in (home, ctx.project_root, KIT)), "backup root overlaps work or installation")
    identity = digest(binding._encode([ctx.project_id, str(ctx.project_root), ctx.host_id,
                                       machine._owner_id(), str(home), str(root)]))
    key = f"install/{ctx.host_id}/install-journal.json"
    assets = inventory()
    retired = set(request["retired"])
    require(all(re.fullmatch(r"agents/cux_(?:v3_)?terra_(?:medium_browser_operator|(?:high|xhigh)_review|high_worker)\.toml", name)
                for name in retired), "invalid retired profile set")
    allowed = set(assets) | retired | {"AGENTS.md", "hooks.json", "config.toml"}
    if action in {"prepare", "install"}:
        changes, writes, saved = prepare(request, home, assets)
        preview = {"host_id": ctx.host_id, "identity": identity, "changes_sha256": digest(binding._encode(changes))}
        if action == "prepare":
            return preview
        require(request["plan"]["transaction"] == preview, "installation preview changed")
    with project.project_lock(ctx, key):
        require(project.resolve_project_context() == ctx and machine.root(ctx) / "backups" / "windows" == root,
                "installation binding changed")
        prior, files = load(ctx, key, root, identity, allowed)
        if action == "install":
            require(prior is None or prior["status"] in {"complete", "rolled_back"},
                    "previous installation requires rollback")
            require(project._existing_info(home / "AGENTS.override.md") is None
                    and prepare(request, home, assets)[0] == changes, "target changed after preview")
            if not changes and prior and prior["status"] == "complete":
                reconcile(home, prior, files, mode="installed")
                return {"status": "INSTALLED", "journal": str(project.project_artifact_path(ctx, key)),
                        "backup": str(root / prior["transaction"]), "new_session_required": True}
            tx = uuid.uuid4().hex
            folder = root / tx
            journal = {"schema_version": 2, "identity": identity, "transaction": tx, "status": "installing",
                       "manifest_sha256": request["plan"]["source_manifest_sha256"],
                       "approved_plan_sha256": request["approved"], "changes": changes, "attempted": 0,
                       "config_unmanaged_sha256": request["plan"]["bootstrap"][1]["unmanaged_after_sha256"]}
            directory(root, create=True)
            project._io_path(folder).mkdir(mode=0o700)
            written = {}
            try:
                for rel, data in saved.items():
                    path = target(folder, rel)
                    directory(path.parent, create=True)
                    fd = os.open(project._io_path(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, FILE_MODE)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(data)
                        stream.flush()
                        os.fsync(stream.fileno())
                    written[rel] = data
                require(checked_files(folder, changes) == saved, "backup verification failed")
            except Exception:
                remove_generation(folder, written)
                raise
            path = save(ctx, key, journal)
            if prior:
                remove_generation(root / prior["transaction"], files)
            require(generations(root) == {tx}, "backup rotation incomplete")
            for i, change in enumerate(changes):
                journal["attempted"] = i + 1
                save(ctx, key, journal)
                rel = change["relative"]
                replace(target(home, rel), before_state(change), writes[rel], after_state(change)[1])
            reconcile(home, journal, saved, mode="installed")
            journal["status"] = "complete"
            save(ctx, key, journal)
            return {"status": "INSTALLED", "codex_home": str(home), "machine_id": request["plan"]["machine_id"],
                    "backup": str(folder), "journal": str(path), "new_session_required": True}

        require(prior is not None, "missing installation transaction")
        require(prior["manifest_sha256"] == digest((KIT / "manifest.json").read_bytes()),
                "rollback requires the verified portable kit for this transaction")
        folder = root / prior["transaction"]
        if action == "verify":
            require(prior["status"] == "complete", "latest installation is incomplete")
            return {"config_unmanaged_sha256": prior["config_unmanaged_sha256"]}
        require(action in {"preview", "rollback"} and Path(request["backup"]) == folder,
                "backup belongs to another transaction")
        needed = reconcile(home, prior, files, mode="rollback")
        if action == "preview":
            return {"mode": "preview", "backup": str(folder), "codex_home": str(home),
                    "restore_or_remove": list(needed), "refuses_later_edits": True,
                    "recursive_delete": False, "restart_required": True}
        if prior["status"] != "rolled_back":
            prior["status"] = "rolling_back"
            save(ctx, key, prior)
            for change in reversed(prior["changes"]):
                rel = change["relative"]
                if rel in needed:
                    replace(target(home, rel), after_state(change), needed[rel], change["mode"])
            require(not reconcile(home, prior, files, mode="rollback"), "rollback readback failed")
            prior["status"] = "rolled_back"
            save(ctx, key, prior)
        return {"status": "ROLLED_BACK", "backup": str(folder), "codex_home": str(home),
                "journal": str(project.project_artifact_path(ctx, key)), "restart_required": True}


if __name__ == "__main__":
    try:
        result = transaction(json.loads(sys.stdin.buffer.read(), object_pairs_hook=binding._unique_pairs))
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        # Never echo the parsed input or file contents through the shell.
        message = str(error) if type(error) is ValueError else type(error).__name__
        print(json.dumps({"error": message}))
        sys.exit(1)
    print(json.dumps(result))

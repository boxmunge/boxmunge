# SPDX-License-Identifier: Apache-2.0
"""The vendored contract v2 is the tagged copy, byte for byte.

A change here means a new contract version was vendored on purpose: update
PROVENANCE.md (tag, tag object, commit) and these hashes in the same commit.
"""
import hashlib
from pathlib import Path

import boxmunge.identity as identity_pkg

CONTRACT_DIR = Path(identity_pkg.__file__).parent / "contract_v2"

PINNED_SHA256 = {
    "CONTRACT.md": "ebd52be55fd184549a03ed22536687690621cee425c113217a6b5cfd9792443c",
    "schemas/asset.put.args.json": "b276ab30404f47e633fea04846dab000ad47d0285da3206b0862c23319781a11",
    "schemas/asset.put.result.json": "712d6b005049bef6d3e41d577e93d3963ea0c279104bdd5757d75329b8292c27",
    "schemas/audit.export.args.json": "aac3f0b0871bdeb93fbe83b9c5a4bcf9b279ef250bf5137da017477d20891b25",
    "schemas/audit.export.result.json": "8d692f9ce5fd69e90fa3462dd4c3c06c957fb3d8e0081a17161102cb4ab04858",
    "schemas/client.rotate.args.json": "6deb4e02e983c6d49c1dbfc29430c0e216b03b8d03dfc7479ace2b91dc0d80f9",
    "schemas/client.rotate.result.json": "d5e20f607538c8e2781da51d46e5c3dd7d0b341bccb61fa7013d938ce0ed2375",
    "schemas/common.json": "e322cdf72fa230bf65d9d8c4616737566a0d8ebfd89a03c7289225e61a142dfb",
    "schemas/envelope.request.json": "840219bca2153b12da4eb948ec2cd80830f585f2caa40110eaf1ade4eeafb212",
    "schemas/envelope.response.json": "586a0eeae260c61083814ec26edb47c1303412311dbbd697fb3e38a1159240ae",
    "schemas/export.snapshot.args.json": "1d42de05eeb450334ba47d9a646a641fa5976361ea0d49a8881ecaf9cc341f53",
    "schemas/export.snapshot.result.json": "70d738cfb63736e11c9573f1b48aad53b691937f977309aa7b1f807ae22c0a17",
    "schemas/health.args.json": "f127c5555a1dbf055ad80cad11af4a525d7582465393e22f56d440b87763a450",
    "schemas/health.result.json": "30afa2e4a77f248a793415fd608eeeb1b2aca26dd4969dc50855d1d2087ea39b",
    "schemas/index.json": "46af91c84e41d639e5420fe24e5758b55a3b55ed882ae6da44a55358edb22095",
    "schemas/invite.create.args.json": "55b62c2a94bb1b59af9d3cf8a0e544f91722e86450f58e6b6d6c9452aa128fcc",
    "schemas/invite.create.result.json": "577b5b9c9b3044eef39200143d4e43b813ce9b20566908de79acfc30661860c4",
    "schemas/journal.defs.json": "c81e89ba050ed5127c12accd246547121cb1e31a4bf634374e4f723753c1ef3d",
    "schemas/journal.export.args.json": "9ec3637d21212ccb01ec402cfa89ee336cfab8e1bbc08e0c6221c235ed4ec06a",
    "schemas/journal.export.result.json": "f57a027e2980623a4318e32cada34bbdabfd7d9ead877db5469bf74fed724acc",
    "schemas/journal.instance_line.json": "b5476e97160cd83c3898f3b5faa8d899863143b29efaf8044b71c0e3f4985bc6",
    "schemas/journal.realm_line.json": "f500bc409cdd5fd52d29f406ee219eef0479b9867774544dafbe7e9f812587d1",
    "schemas/keys.rotate.args.json": "0d8e74994a8357e4807aea592a3415032632be7c2b64d128cbc2f48552a81b33",
    "schemas/keys.rotate.result.json": "81476e617d88801a782fa6242a3745dd67a4038980ea0532922b8fa5f47f64fe",
    "schemas/member.disable.args.json": "270fa4f60f7a10b8ceae985366194c38c6fafa9e8b562f050eb3f68e5f81433f",
    "schemas/member.disable.result.json": "7abc9cb5c3ecd6fd2744591e96db8896c205709d03acc6df18fd20f7f965fd9e",
    "schemas/member.enable.args.json": "a1d5ab9b7efe36b8ffdcd84bd0539ed06df95974dafef05fa83ab92cc7b7eff4",
    "schemas/member.enable.result.json": "502e89812962d64d2df22f36b7b1e7713e25affab018a15d9406565f7fc4f21d",
    "schemas/member.list.args.json": "b9ba0280e6b1bb684d740f7a17ff4d71d7d9530823bcceecd014773b67bade8c",
    "schemas/member.list.result.json": "089b91efa97090ac127b8eddbaa3a69a118c0c05faa439c04723c68cae6c737f",
    "schemas/member.reinvite.args.json": "f57eada54481f6b86458767dae071a23a889d9e62642eee6e0e68584e2b5898c",
    "schemas/member.reinvite.result.json": "5c94054b8d8919d419ad515ceee5cacec9f7a86f0844afd594edd3d7ace19cb6",
    "schemas/ping.args.json": "f06099e149c806edca1a20b1734968873905503b334607c6c37a8c356b50471e",
    "schemas/ping.result.json": "b899fec6a4a33440e003b845c6924495187b53344f793624ed9761fd6a034c88",
    "schemas/realm.apply.args.json": "d7daea1521f7170bdf5595fd8fd42e9f057d6c96272364f14ee66452a3dc9a92",
    "schemas/realm.apply.result.json": "b96afc0ad5865f408a1c03443f778ef5df1832d7437edb64ed9994fd2d450924",
    "schemas/realm.list.args.json": "49d0ad2d89d111f9b6fd337b4ecacd07ecb593443bd976f37b257ec276886105",
    "schemas/realm.list.result.json": "7a6adb8c50b06600ef9d44be4a8a7f4edb83a21747c16ec74326c40ccf022fab",
    "schemas/realm.prune.args.json": "e5344008ffc818764195f1d6b4f26e93c98d2557b9144c23d45bdcf5b3f72484",
    "schemas/realm.prune.result.json": "2ee3275505eafa4f95b47814ea192bbfa11d497032d18c5597b4b72c1e2c34a9",
    "schemas/realm.status.args.json": "23d59ddb726aa7d3eb38e2eefa411a143fcb242cb7932c2c22b24c295ca7b92f",
    "schemas/realm.status.result.json": "f800e30de40b5cdb8a389cc95d70c386647f8d9ef80379e722fce949bde3422b",
    "schemas/realm.tombstone.args.json": "492c218563cd6f8494b4630ef90c6d561e35bf3f6690de544378e03751ec09e4",
    "schemas/realm.tombstone.result.json": "8d77443574078841c0b5d7e3319c838722b1f3b3279aa94087141ec9a5344c41",
    "schemas/restore.finalise.args.json": "1d9fd6f5ba001520f147013a3a9d7401983f5095e138c48e3808f44a8a54bcea",
    "schemas/restore.finalise.result.json": "78c365459f5acc0d3d217bb3d89aed038ec7a83c8d43ff6e7d5b8d40b8aeb4b7",
    "vectors/cookie-strip.json": "090e53497e0cc249cc9dc30f3c2930890e199de7f5a6aa62081a47e073f1b430",
}


def test_every_vendored_file_matches_its_pin():
    found = {
        p.relative_to(CONTRACT_DIR).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in CONTRACT_DIR.rglob("*")
        if p.is_file() and p.name != "PROVENANCE.md" and "__pycache__" not in p.parts
    }
    assert found == PINNED_SHA256


def test_provenance_names_tag_and_both_shas():
    text = (CONTRACT_DIR / "PROVENANCE.md").read_text()
    assert "contract-v2.1" in text
    assert "4e88024592a532655328955b8df88d54197c1397" in text
    assert "d6395348de644ca44fadd86b5b8034c93272b00e" in text
    assert PINNED_SHA256["CONTRACT.md"] in text   # the sha256 the pin was cut from

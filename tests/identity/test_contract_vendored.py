# SPDX-License-Identifier: Apache-2.0
"""The vendored contract v1 is the tagged copy, byte for byte.

A change here means a new contract version was vendored on purpose: update
PROVENANCE.md (tag, tag object, commit) and these hashes in the same commit.
"""
import hashlib
from pathlib import Path

import boxmunge.identity as identity_pkg

CONTRACT_DIR = Path(identity_pkg.__file__).parent / "contract_v1"

PINNED_SHA256 = {
    "CONTRACT.md": "32ffa96cfde6f2c0fbf8b89acbc8f4416aa4ff58b5f9962481996a86eddc11d2",
    "schemas/asset.put.args.json": "df4f25f4526f2a949b0d435bf908f1c454cfdf9c3dd2dabb02afd75e507b60f1",
    "schemas/asset.put.result.json": "20de684219ef7039d374bebbfc171c7e7584f632c16e2d8d93cb41533b4518b3",
    "schemas/audit.export.args.json": "911d4a7279e6b429bcbaa3719f9dc86ec6f17a097a552a33fef049b996b482bd",
    "schemas/audit.export.result.json": "84b0f534b2ff23228a5daad31c3f59e840d4483b468e0385cc06d846e9c868d5",
    "schemas/client.rotate.args.json": "172144bc6c5120e5903ca61bf07a533f7ed170fe3e5cb7599044267e95e45434",
    "schemas/client.rotate.result.json": "25a29e80f19a2cdb643153a5c49e33923adcb15212bca33e1d419de8857af807",
    "schemas/common.json": "85aec06e86ce8bc14e4f7e70d5169dbd9ba54cf878027c8c916c6710b33dcdb1",
    "schemas/envelope.request.json": "361f9445c7fef7a4870e292ed64e3f6232b00bf6fe1fab90b1ec6c1736cac214",
    "schemas/envelope.response.json": "a6d93746b5e4edeedb6a76a1feb4edcdf5ee6ba859244fa2aba026299f711a32",
    "schemas/export.snapshot.args.json": "17db190dbc004b3c92d4318502606f648d9caeb8f42fe4927a6a412f53256bd8",
    "schemas/export.snapshot.result.json": "e00efed8fb88734f10ec0dab635e506a9bd22694e6db37dc70a24582ba8d61c0",
    "schemas/health.args.json": "6beddda7da08a338423a1f5048c0ceebedb783159ef948d5466bc8bee400d30b",
    "schemas/health.result.json": "fd57e54ec73cf77d2cc227976e39b168b9b05b2a9952b9d84b9c1313142cb0e3",
    "schemas/index.json": "a1c84702ea6bf7ef41c59ed16fe38914f81ffe5180b14e1480d54c6bedfb0f70",
    "schemas/invite.create.args.json": "03a29abcbad3f77808afe8844860c3412dd924be7516f07e7f63b81e93f0af2c",
    "schemas/invite.create.result.json": "56d7668e13f38efe48ed138995439e7515f4484f42e7e3cf683b86bc30a5493b",
    "schemas/journal.export.args.json": "2214f3df6781189933349a9b89352b510312038637aec38140e3c86f34e747c9",
    "schemas/journal.export.result.json": "102d1cf5994c98a5c970546dc701f15820f7d2cb460aef4e6c159712ca183e92",
    "schemas/keys.rotate.args.json": "2ddb14ea0f85b6556f109810fc03277a222b0709e22e5deab434a137945b9fdf",
    "schemas/keys.rotate.result.json": "9dbd2d9126c90b48a1bfa79945220ab1719026b0796c217833c42e863a250133",
    "schemas/member.disable.args.json": "85a86a97d9c80ad94a31c2fadf85403544efd99b8370097eeaad45a77a651c1a",
    "schemas/member.disable.result.json": "49faed591a40472d9dc88ab1d418cd6a0c8306fb06e31f9799755468545fefb2",
    "schemas/member.enable.args.json": "81400545660d19879e1925df9ebbc48d5f00db429a0645240f8b17e035f6c116",
    "schemas/member.enable.result.json": "6719c6799196a3521ee0e5b0406d1aeddf5ace307975cd61d681db4abd3a1ccc",
    "schemas/member.list.args.json": "fe6bfbd6d1b6eb5e91ee2099aa6af39fc5f096b318ddfd8d9e4dd10ae3ebc174",
    "schemas/member.list.result.json": "86d4048eb6a6fe1ad9e2070a9e1c8794fa16fb6c7c963bdb595c2e329eaea069",
    "schemas/member.reinvite.args.json": "e5856f99de63d69fa1dc82548398e589e1aa9f7fd9415c3e9c4463bb42ab83e4",
    "schemas/member.reinvite.result.json": "21a035c0c6b0c2c8a5c340ff9ec670e54db8b6ab33ea1ea53ec1b67a8e8af72e",
    "schemas/ping.args.json": "cbd3055bf2b70e65825ca522449e8788e8bbf48755d3476c6bb1851089b1415c",
    "schemas/ping.result.json": "f61f7917472afaf9cbbc329cdeaf8536901c0690f1720d1547681269526dcf39",
    "schemas/realm.apply.args.json": "c29ed1d76524a07142d314c0bcd2662e5362929d1dc520ecaf21d55282d55196",
    "schemas/realm.apply.result.json": "75d2590d65b39da92baf2c71dc5a8e98b33630e198bc4614e7c983a1c74347be",
    "schemas/realm.list.args.json": "3915b05a2c90ff183833a26e99e1ffb4dc5ad18abee3c8d8b14d4d5267a89bc4",
    "schemas/realm.list.result.json": "af4ad37668a49c8c61af838fe5d6ecc7f4510c318cccb5ecbef7bebc1053be17",
    "schemas/realm.prune.args.json": "f38fa933c829da530758b49558c16ab8b9c8e6e79ea7b6f7e02a1907ad2184a7",
    "schemas/realm.prune.result.json": "2f060d1bb4614aa3fd79475b3c2d35c1ee70c9f42f8be624c08396e0ab81b8a2",
    "schemas/realm.status.args.json": "5992615629faadce0f4e164041d148fe17e0c21f8a909536167ec21c6a5b5cfa",
    "schemas/realm.status.result.json": "9fdaf8e8589c364a9926e65a6e99baf73751b58526e191ed598b5b5ab549eaeb",
    "schemas/realm.tombstone.args.json": "4dd407525d20d0280cf60d4b0b124a176bfb36771d0bc8487d0f99f93b9e8974",
    "schemas/realm.tombstone.result.json": "4712e2076526bb0330b8b5333b27f49babdedbd020be4e1f365414c036b27084",
    "schemas/restore.finalise.args.json": "3099c9492927ea0a87c53289ad1cbc4906d3e1a9f57c6acdbd32ab7c7e316bd9",
    "schemas/restore.finalise.result.json": "65a1c854d5296bca43ac050b18c3487892a14aa555f5c515ff44c54d804d0f6e",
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
    assert "contract-v1" in text
    assert "d321509449654f78e8c4ed9f2cdfdb4a37279ac6" in text
    assert "fafa52446e88542004efcd34f72579a32bd827de" in text

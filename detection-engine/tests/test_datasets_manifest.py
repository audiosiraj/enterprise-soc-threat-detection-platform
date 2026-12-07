import re

from soc_engine.datasets import ALL_DOWNLOADS, DATASETS_DIR, SOURCES, sha256_of


def test_every_dataset_is_pinned_to_a_commit_and_a_hash():
    for item in ALL_DOWNLOADS:
        _repository, commit, _licence = SOURCES[item.source]
        assert re.fullmatch(r"[0-9a-f]{40}", commit)  # a full commit ID, not a branch name
        assert f"/{commit}/" in item.url
        assert item.url.startswith("https://raw.githubusercontent.com/")
        assert re.fullmatch(r"[0-9a-f]{64}", item.sha256)


def test_datasets_stay_inside_the_ignored_datasets_folder():
    for item in ALL_DOWNLOADS:
        assert item.local_path.is_relative_to(DATASETS_DIR)


def test_local_file_names_are_unique():
    names = [item.local_path.name for item in ALL_DOWNLOADS]
    assert len(names) == len(set(names))


def test_sha256_of(tmp_path):
    path = tmp_path / "hello.txt"
    path.write_bytes(b"hello")
    # Known SHA-256 of the bytes "hello"
    expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert sha256_of(path) == expected

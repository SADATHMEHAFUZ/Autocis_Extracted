from extract_cis_commands import normalize_cmd, classify_os, extract_candidates_from_text

def test_normalize_cmd_multiline():
    s = "chmod 600 /etc/ssh/sshd_config\n# comment\nchown root:root /etc/ssh/sshd_config"
    out = normalize_cmd(s)
    assert "chmod 600 /etc/ssh/sshd_config" in out
    assert "chown root:root /etc/ssh/sshd_config" in out
    assert '\n' not in out

def test_classify_os():
    assert classify_os("Get-NetFirewallProfile -Profile Domain") == "windows"
    assert classify_os("chmod 600 /etc/ssh/sshd_config") == "linux"
    assert classify_os("some random text /var/log") == "linux" or classify_os("some random text /var/log") == "unknown"

def test_extract_candidates_sample():
    text = "Some intro\n\n    chmod 600 /etc/ssh/sshd_config\nMore text\nGet-NetFirewallProfile -Profile Domain\n"
    cands = extract_candidates_from_text(text)
    assert any("chmod 600 /etc/ssh/sshd_config" in c for c in cands)
    assert any("Get-NetFirewallProfile" in c for c in cands)

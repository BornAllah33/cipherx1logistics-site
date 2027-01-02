#!/usr/bin/env python3
# ftc-feed :: publish — turn the staged data/ changes into one createCommitOnBranch request.
# by King Power Allah — 8, Build or Destroy — peace!
#
# Usage: publish.py <owner/repo> <branch> <expected head sha> <headline>  > request.json
# GitHub makes the commit itself and signs it, so it shows as verified. The
# expected head makes it fail (and the next run retry) if the branch moved.
import base64, json, subprocess, sys

repo, branch, head, headline = sys.argv[1:5]
out = subprocess.run(["git", "diff", "--cached", "--name-status", "-z", "--no-renames"],
                     check=True, capture_output=True).stdout.decode()
parts = [p for p in out.split("\0") if p]
adds, dels = [], []
for status, path in zip(parts[0::2], parts[1::2]):
    if not path.startswith("data/"):
        sys.exit(f"refusing to publish a file outside data/: {path}")
    if status == "D":
        dels.append({"path": path})
    elif status in ("A", "M"):
        with open(path, "rb") as f:
            adds.append({"path": path, "contents": base64.b64encode(f.read()).decode()})
    else:
        sys.exit(f"unexpected change {status} on {path}")
if not adds and not dels:
    sys.exit("nothing staged")
query = ("mutation($input: CreateCommitOnBranchInput!) "
         "{ createCommitOnBranch(input: $input) { commit { oid url } } }")
inp = {"branch": {"repositoryNameWithOwner": repo, "branchName": branch},
       "message": {"headline": headline},
       "expectedHeadOid": head,
       "fileChanges": {"additions": adds, "deletions": dels}}
json.dump({"query": query, "variables": {"input": inp}}, sys.stdout)
print(f"{len(adds)} file(s) added or changed, {len(dels)} deleted", file=sys.stderr)

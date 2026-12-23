//! Has the baseline file changed since the last commit, or on this branch?
//!
//! A reviewer has to notice if somebody made the build green by adding to the baseline. This only
//! informs the Markdown report: it never changes the verdict, and never fails a run. It only reads:
//! git may not write its index, ask for a password or fetch.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// The names that the agent hook also looks for.
const DEFAULT_NAMES: [&str; 2] = [".rowtrap-baseline.json", ".stride-baseline.json"];
const GIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BaselineFile {
    #[default]
    None,
    /// Passed with `--baseline`.
    Used { path: String, state: GitState },
    /// In the repository, but this run did not use it.
    NotUsed { path: String, state: GitState },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitState {
    /// Not in a repository, no git, or git failed.
    Unknown,
    /// Not in the last commit.
    NotCommitted,
    /// Differs from the last commit.
    Uncommitted,
    /// Differs from, or does not exist in, the commit where this branch left the named one.
    ChangedSince(String),
    AddedSince(String),
    /// The same as the last commit and as the named branch.
    Unchanged(String),
    /// The same as the last commit, but there is no other branch here to compare it with.
    NoBranch,
}

/// The variables of a GitHub Actions run that say what a pull request will be merged into.
#[derive(Debug, Clone, Default)]
pub struct PullRequest {
    pub base: Option<String>,
    pub reference: Option<String>,
    pub sha: Option<String>,
}

impl PullRequest {
    pub fn from_env() -> Self {
        let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        Self {
            base: var("GITHUB_BASE_REF"),
            reference: var("GITHUB_REF"),
            sha: var("GITHUB_SHA"),
        }
    }
}

/// `passed` is the `--baseline` file. Without one, looks for a file with a default name in `folder`
/// and in the root of its repository.
pub async fn inspect(passed: Option<&Path>, folder: &Path, pr: &PullRequest) -> BaselineFile {
    if let Some(path) = passed {
        return BaselineFile::Used {
            path: path.display().to_string(),
            state: state(&folder.join(path), pr).await,
        };
    }
    let root = git(folder, &["rev-parse", "--show-toplevel"]).await.map(PathBuf::from);
    for folder in [Some(folder.to_owned()), root].into_iter().flatten() {
        for name in DEFAULT_NAMES {
            let path = folder.join(name);
            if path.is_file() {
                return BaselineFile::NotUsed { path: name.to_owned(), state: state(&path, pr).await };
            }
        }
    }
    BaselineFile::None
}

async fn state(path: &Path, pr: &PullRequest) -> GitState {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return GitState::Unknown;
    };
    if git(folder, &["rev-parse", "--is-inside-work-tree"]).await.as_deref() != Some("true") {
        return GitState::Unknown;
    }
    let file = format!("./{name}");
    let Some(committed) = blob(folder, "HEAD", &file).await else {
        return GitState::NotCommitted;
    };
    let Some(status) = git(folder, &["--literal-pathspecs", "status", "--porcelain", "--", &file]).await else {
        return GitState::Unknown;
    };
    // `git status` says nothing about a file hidden with `git update-index`, so compare the content
    // too. Git may have converted its line endings on checkout.
    let mut same = false;
    for flags in [&["hash-object"][..], &["hash-object", "--no-filters"]] {
        let args = [flags, &["--", &file]].concat();
        same = same || git(folder, &args).await.as_ref() == Some(&committed);
    }
    if !status.is_empty() || !same {
        return GitState::Uncommitted;
    }
    let Some((branch, start)) = branch_start(folder, pr).await else {
        return GitState::NoBranch;
    };
    match blob(folder, &start, &file).await {
        Some(before) if before == committed => GitState::Unchanged(branch),
        Some(_) => GitState::ChangedSince(branch),
        None => GitState::AddedSince(branch),
    }
}

async fn blob(folder: &Path, commit: &str, file: &str) -> Option<String> {
    git(folder, &["rev-parse", "-q", "--verify", &format!("{commit}:{file}")]).await
}

/// The branch that this one will be merged into, and the last commit they have in common.
async fn branch_start(folder: &Path, pr: &PullRequest) -> Option<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    if let Some(base) = &pr.base {
        candidates.push((format!("origin/{base}"), format!("refs/remotes/origin/{base}")));
        candidates.push((base.clone(), format!("refs/heads/{base}")));
        // GitHub checks out a merge of the pull request into its base, which is the first parent. It
        // is all there is to compare with if the checkout has no other branch.
        let merge = pr.reference.as_deref().is_some_and(|r| r.starts_with("refs/pull/") && r.ends_with("/merge"));
        if merge && pr.sha.is_some() && git(folder, &["rev-parse", "HEAD"]).await == pr.sha {
            candidates.push((base.clone(), "HEAD^1".to_owned()));
        }
    } else {
        if let Some(name) = git(folder, &["rev-parse", "--abbrev-ref", "origin/HEAD"]).await {
            candidates.push((name.clone(), format!("refs/remotes/{name}")));
        }
        for (name, place) in [("origin/main", "remotes"), ("origin/master", "remotes"), ("main", "heads"), ("master", "heads")] {
            candidates.push((name.to_owned(), format!("refs/{place}/{name}")));
        }
    }
    for (name, reference) in candidates {
        if let Some(start) = git(folder, &["merge-base", &reference, "HEAD"]).await {
            return Some((name, start));
        }
    }
    None
}

/// The output of a git command, or `None` if there is no git, it failed or it took too long.
async fn git(folder: &Path, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new("git");
    command
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(folder)
        // A git hook that runs Rowtrap sets these, for the folder it started in.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_TERMINAL_PROMPT", "0")
        // Partial clones fetch missing objects. Rowtrap makes no outbound requests.
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(GIT_TIMEOUT, command.output()).await.ok()?.ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    output.status.success().then(|| text.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder that is deleted at the end of the test.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("rowtrap-git-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, text: &str) {
            std::fs::write(self.0.join(DEFAULT_NAMES[0]), text).unwrap();
        }

        fn git(&self, args: &str) -> String {
            let done = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false"])
                .args(args.split_whitespace())
                .current_dir(&self.0)
                .output()
                .unwrap();
            assert!(done.status.success(), "git {args}: {}", String::from_utf8_lossy(&done.stderr));
            String::from_utf8(done.stdout).unwrap().trim().to_owned()
        }

        /// A repository whose branch `main` has a baseline.
        fn repository(name: &str) -> Self {
            let folder = Self::new(name);
            folder.git("init -q -b main");
            folder.write("one\n");
            folder.git("add -A");
            folder.git("commit -q -m one");
            folder
        }

        async fn state(&self) -> GitState {
            self.state_for(&PullRequest::default()).await
        }

        async fn state_for(&self, pr: &PullRequest) -> GitState {
            match inspect(Some(Path::new(DEFAULT_NAMES[0])), &self.0, pr).await {
                BaselineFile::Used { path, state } if path == DEFAULT_NAMES[0] => state,
                other => panic!("{other:?}"),
            }
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn changes_are_found_in_the_working_tree_and_on_the_branch() {
        let repo = Folder::repository("changes");
        let same = GitState::Unchanged("main".into());
        assert_eq!(repo.state().await, same);
        repo.git("switch -q -c feature");
        assert_eq!(repo.state().await, same);

        repo.write("two\n");
        assert_eq!(repo.state().await, GitState::Uncommitted);
        repo.git("add -A");
        assert_eq!(repo.state().await, GitState::Uncommitted, "staged");
        repo.git("commit -q -m two");
        assert_eq!(repo.state().await, GitState::ChangedSince("main".into()), "committed on the branch");
        repo.write("one\n");
        repo.git("commit -q -a -m back");
        assert_eq!(repo.state().await, same, "undone");

        // Hidden from `git status`.
        repo.git("update-index --assume-unchanged .rowtrap-baseline.json");
        repo.write("three\n");
        assert_eq!(repo.git("status --porcelain"), "");
        assert_eq!(repo.state().await, GitState::Uncommitted);
    }

    #[tokio::test]
    async fn a_change_on_main_after_the_branch_started_is_not_blamed_on_the_branch() {
        let repo = Folder::repository("main-moved");
        repo.git("branch feature");
        repo.write("two\n");
        repo.git("commit -q -a -m two");
        repo.git("switch -q feature");
        assert_eq!(repo.state().await, GitState::Unchanged("main".into()));
    }

    #[tokio::test]
    async fn new_and_uncommitted_files_are_told_apart() {
        let repo = Folder::new("new");
        repo.git("init -q -b main");
        repo.git("commit -q --allow-empty -m empty");
        repo.write("one\n");
        assert_eq!(repo.state().await, GitState::NotCommitted);
        std::fs::write(repo.0.join(".gitignore"), "*.json\n").unwrap();
        assert_eq!(repo.state().await, GitState::NotCommitted, "ignored");
        repo.git("switch -q -c feature");
        repo.git("add -f .rowtrap-baseline.json");
        repo.git("commit -q -m new");
        assert_eq!(repo.state().await, GitState::AddedSince("main".into()));
    }

    #[tokio::test]
    async fn a_pull_request_is_compared_with_its_base_if_the_checkout_has_it() {
        let repo = Folder::repository("pr");
        repo.git("switch -q -c feature");
        repo.write("two\n");
        repo.git("commit -q -a -m two");
        repo.git("switch -q main");
        repo.git("merge -q --no-ff -m merge feature");
        let sha = repo.git("rev-parse HEAD");
        let pr = PullRequest { base: Some("main".into()), reference: Some("refs/pull/7/merge".into()), sha: Some(sha) };

        // What actions/checkout leaves behind: no branch, and as many commits as `fetch-depth` says.
        for (depth, want) in [(1, GitState::NoBranch), (2, GitState::ChangedSince("main".into()))] {
            let clone = Folder::new(&format!("pr-{depth}"));
            clone.git(&format!("clone -q --depth {depth} file://{} .", repo.0.display()));
            clone.git("checkout -q --detach");
            clone.git("branch -q -D main");
            clone.git("remote remove origin");
            assert_eq!(clone.state_for(&pr).await, want, "fetch-depth {depth}");
            // Checked out by another commit, its first parent says nothing about the base.
            let other = PullRequest { sha: Some("0".repeat(40)), ..pr.clone() };
            assert_eq!(clone.state_for(&other).await, GitState::NoBranch);
        }
        assert_eq!(repo.state_for(&PullRequest { base: Some("no-such".into()), ..PullRequest::default() }).await, GitState::NoBranch);
    }

    #[tokio::test]
    async fn no_repository_and_no_commit_are_no_error() {
        let plain = Folder::new("plain");
        assert_eq!(inspect(None, &plain.0, &PullRequest::default()).await, BaselineFile::None);
        plain.write("one\n");
        assert_eq!(plain.state().await, GitState::Unknown);
        plain.git("init -q");
        assert_eq!(plain.state().await, GitState::NotCommitted);
        assert_eq!(inspect(Some(Path::new("/no/such/file")), &plain.0, &PullRequest::default()).await, BaselineFile::Used {
            path: "/no/such/file".into(),
            state: GitState::Unknown,
        });
    }

    #[tokio::test]
    async fn an_unused_baseline_is_found_from_a_subfolder() {
        let repo = Folder::repository("unused");
        let sub = repo.0.join("api");
        std::fs::create_dir(&sub).unwrap();
        let found = |state| BaselineFile::NotUsed { path: DEFAULT_NAMES[0].to_owned(), state };
        assert_eq!(inspect(None, &sub, &PullRequest::default()).await, found(GitState::Unchanged("main".into())));
        repo.write("two\n");
        assert_eq!(inspect(None, &sub, &PullRequest::default()).await, found(GitState::Uncommitted));
    }
}

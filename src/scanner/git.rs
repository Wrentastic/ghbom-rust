use tempfile::TempDir;

use crate::error::{AppError, Result};

pub fn clone_to_temp(owner: &str, repo: &str, branch: &str) -> Result<TempDir> {
    let url = format!("https://github.com/{}/{}.git", owner, repo);

    let tmp = tempfile::TempDir::new()
        .map_err(|e| AppError::Io(std::io::Error::other(e.to_string())))?;

    let tmp_path = tmp.path().to_path_buf();
    let url_clone = url.clone();
    let branch_clone = branch.to_string();

    let join_result = std::thread::spawn(move || {
        let mut fo = git2::FetchOptions::new();
        fo.depth(1);

        let mut builder = git2::build::RepoBuilder::new();
        builder.branch(&branch_clone);
        builder.fetch_options(fo);
        builder.clone(&url_clone, &tmp_path)
    })
    .join();

    match join_result {
        Ok(Ok(_repo)) => {}
        Ok(Err(e)) => return Err(AppError::GitClone(e)),
        Err(_) => {
            return Err(AppError::GitClone(git2::Error::from_str(
                "clone thread panicked",
            )));
        }
    }

    Ok(tmp)
}

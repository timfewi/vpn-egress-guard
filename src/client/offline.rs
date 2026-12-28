use crate::{
    domain::{
        lease::{self, Evidence},
        profile::{LIMIT, Profile},
    },
    platform::files,
};
use std::path::Path;
pub fn validate(path: &Path) -> Result<(), &'static str> {
    let bytes = files::offline(path, LIMIT).map_err(files::FileError::message)?;
    Profile::parse(&bytes).map(|_| ())
}

pub fn explain(path: &Path) -> Result<bool, &'static str> {
    let bytes = files::offline(path, lease::LIMIT).map_err(files::FileError::message)?;
    Ok(Evidence::parse(&bytes)?.agrees())
}

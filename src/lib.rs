//! Read .NET assembly metadata (ECMA-335, Partition II) straight from the
//! bytes of a PE file, with no .NET runtime.
//!
//! The path through a file is the one the CLR loader takes: the PE optional
//! header's data directory 14 points at the CLI header, which points at the
//! metadata root (`BSJB`), whose stream headers locate the `#~` table stream
//! and the `#Strings`, `#US`, `#GUID` and `#Blob` heaps. Every table row is
//! decoded with column widths computed from the row counts and heap sizes,
//! and signatures are decoded from `#Blob` into readable IL-style text.
//!
//! ```no_run
//! let bytes = std::fs::read("Sample.dll").unwrap();
//! let asm = clr_meta::Assembly::parse(&bytes).unwrap();
//! for t in 0..asm.tables.rows(clr_meta::tables::Table::TypeDef) {
//!     println!("{}", asm.type_def_name(t + 1));
//! }
//! ```

use std::fmt;

macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::Error::new(format!($($arg)*)))
    };
}

pub mod assembly;
pub mod canonical;
pub mod il;
pub mod metadata;
pub mod output;
pub mod pe;
mod reader;
pub mod sig;
pub mod tables;

pub use assembly::Assembly;

/// Error type for every fallible operation in this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Error(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

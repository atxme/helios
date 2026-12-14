use std::{future::Future, sync::LazyLock};

pub fn block_on<T>(future: impl Future<Output = T>) -> T {
    static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("in-memory fuzz runtime must start")
    });
    RUNTIME.block_on(future)
}

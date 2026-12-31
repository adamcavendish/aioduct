use std::ops::Deref;
use std::sync::Arc;

pub(crate) enum EngineRef<'a, E> {
    Borrowed(&'a E),
    Owned(Box<E>),
}

impl<'a, E: Clone> EngineRef<'a, E> {
    pub(crate) fn try_clone_for_lifetime(&self) -> EngineRef<'a, E> {
        match self {
            EngineRef::Borrowed(r) => EngineRef::Borrowed(r),
            EngineRef::Owned(o) => EngineRef::Owned(o.clone()),
        }
    }
}

impl<E> Deref for EngineRef<'_, E> {
    type Target = E;

    fn deref(&self) -> &E {
        match self {
            EngineRef::Borrowed(r) => r,
            EngineRef::Owned(o) => o,
        }
    }
}

pub(super) enum ObserverRef<'a, O> {
    Borrowed(&'a O),
    Owned(Arc<O>),
}

impl<O> Clone for ObserverRef<'_, O> {
    fn clone(&self) -> Self {
        match self {
            Self::Borrowed(r) => Self::Borrowed(r),
            Self::Owned(o) => Self::Owned(Arc::clone(o)),
        }
    }
}

impl<O> Deref for ObserverRef<'_, O> {
    type Target = O;

    fn deref(&self) -> &O {
        match self {
            Self::Borrowed(r) => r,
            Self::Owned(o) => o,
        }
    }
}

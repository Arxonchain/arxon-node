//! Storage migrations.

use frame_support::{
	migrations::VersionedMigration, pallet_prelude::*, traits::UncheckedOnRuntimeUpgrade,
};

use crate::{weights::WeightInfo, Config, KnownLeaves, Leaves, Pallet, TreeId};

/// Builds the empty subtree chains of both trees on a chain that ran before
/// this pallet existed, as genesis does on a new chain.
pub struct BuildZeros<T>(PhantomData<T>);

impl<T: Config> UncheckedOnRuntimeUpgrade for BuildZeros<T> {
	fn on_runtime_upgrade() -> Weight {
		let mut weight = Weight::zero();
		for tree in [TreeId::Note, TreeId::Membership] {
			let _ = Pallet::<T>::empty_root(tree);
			let levels = u64::from(tree.depth()) + 1;
			weight = weight
				.saturating_add(T::DbWeight::get().reads_writes(levels, levels))
				.saturating_add(T::WeightInfo::insert());
		}
		weight
	}
}

/// Version 0 to 1: see [`BuildZeros`].
pub type V0ToV1<T> =
	VersionedMigration<0, 1, BuildZeros<T>, Pallet<T>, <T as frame_system::Config>::DbWeight>;

/// Fills [`Leaves`] from [`KnownLeaves`] so `getNoteLeaf` is O(1).
pub struct BuildLeaves<T>(PhantomData<T>);

impl<T: Config> UncheckedOnRuntimeUpgrade for BuildLeaves<T> {
	fn on_runtime_upgrade() -> Weight {
		let mut writes = 0u64;
		let mut reads = 0u64;
		for (tree, leaf, index) in KnownLeaves::<T>::iter() {
			reads = reads.saturating_add(1);
			if Leaves::<T>::get(tree, index).is_none() {
				Leaves::<T>::insert(tree, index, leaf);
				writes = writes.saturating_add(1);
			}
			reads = reads.saturating_add(1);
		}
		T::DbWeight::get().reads_writes(reads, writes)
	}
}

/// Version 1 to 2: see [`BuildLeaves`].
pub type V1ToV2<T> =
	VersionedMigration<1, 2, BuildLeaves<T>, Pallet<T>, <T as frame_system::Config>::DbWeight>;

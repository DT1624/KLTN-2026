# Biên bản B: mục đột biến bỏ khỏi bộ lõi, và ca bắt chúng

Đột biến cũ (935 mục) nằm ở `tests/mutation/engine/` (bộ máy đột biến theo loại do `core.py` nạp, kèm bảng 935 mục cũ để tra cứu; biên bản này nằm cạnh). Bộ lõi `tests/mutation/core.py` giữ nhóm A (rào lặng lẽ đạt / quyền cốt lõi) và nhóm C (chỉ bị bắt gián tiếp, giữ tạm tới khi có ca riêng). Nhóm B = mục đã bị bắt bởi một ca nêu đúng rào, nên không cần chạy lại mỗi lần.

Cột `nhóm`: B = bỏ khỏi lõi; A/C = còn trong `core.py` (ghi kèm để đối chiếu; ca bắt lấy từ cùng lượt log).

Nguồn: Move và Go lấy từ log lượt 23/12 (`.run/test-logs/2026-12-23/p4-final-mut-contracts.log`, `song-song-backend-s0.log`, `song-song-backend-s1.log`, `147-mut-mig*.log`); TS chạy lại MỘT lượt `engine/frontend.py` (log `bb-frontend-cu.log`); UI ở phần 3.

## 1. Move và Go: mục → ca bắt

### 1.1 Move

| mục | nhóm | số ca đỏ | ca bắt (tối đa ba tên đầu) |
|---|---|---|---|
| SL-batch-increasing | B | 1 | suspend_many_rejects_non_increasing_indices |
| SL-batch-order-removed | B | 3 | reinstate_many_rejects_descending_indices, revoke_many_rejects_descending_pair_inside_longer_batch, suspend_many_rejects_non_increasing_indices |
| SL-bsl-order | B | 8 | bsl_bit_order_index_0, bsl_bit_order_index_1, bsl_bit_order_index_131071_last |
| SL-own-state | A | 5 | admin_revoked_issuer_cannot_revoke_own_vc, admin_suspended_issuer_cannot_revoke_many_own_vcs, admin_suspended_issuer_cannot_revoke_own_vc |
| SL-parent-check | A | 11 | admin_cannot_revoke_many_of_another_issuers_vcs, admin_cannot_revoke_one_of_another_issuers_vc, other_issuer_cannot_revoke_someone_elses_list |
| SL-reinstate-admin-only | A | 4 | issuer_cannot_reinstate_own_suspension, parent_cannot_reinstate_sub_issuer_vc, stranger_cannot_reinstate |
| AU-current-parent | A | 2 | reapproved_parent_loses_authority_over_old_sub_issuer, reissue_rejects_parent_that_was_reapproved |
| SL-skip-revoked | A | 2 | already_revoked_index_is_skipped_in_many, revocation_is_one_way |
| SL-suspend-revoked | A | 2 | revocation_is_one_way, suspend_many_skips_already_suspended_and_revoked |
| SL-suspend-twice | B | 1 | suspend_many_skips_already_suspended_and_revoked |
| SL-reissue-nolist | B | 1 | reissue_rejects_old_issuer_without_list |
| VA-reissue-issuer-active | A | 4 | reissue_rejects_admin_caller, reissue_rejects_signer_who_is_not_an_issuer, reissue_rejects_suspended_signer |
| VA-reissue-old-authority | A | 2 | reissue_rejects_old_issuer_that_is_a_stranger, reissue_rejects_parent_that_was_reapproved |
| VA-reissue-old-parent | B | 2 | reissue_by_parent_replaces_sub_issuer_vc_into_parents_own_list, reissue_rejects_old_issuer_without_list |
| VA-reissue-revoke-old | B | 9 | reissue_by_parent_replaces_sub_issuer_vc_into_parents_own_list, reissue_chain_each_old_index_revoked_once_and_counts_exact, reissue_rejects_old_index… |
| VA-revoke-root-admin | A | 5 | admin_cannot_revoke_root, revoke_root_checks_root_before_existence, revoke_root_rejects_issuer_even_for_own_root |
| VA-revoke-root-notfound | B | 1 | revoke_root_rejects_unknown_root |
| VA-revoke-root-twice | B | 1 | revoke_root_twice_aborts |
| e3-vc-type-32-allowed | A | 2 | anchor_rejects_delegation_bit_32_even_if_issuer_holds_it, reissue_rejects_delegation_bit_32 |
| e4-approve-pending-root | B | 3 | admin_cannot_approve_issuer_for_pending_root, delegator_cannot_approve_sub_issuer_for_pending_root, root_cannot_approve_issuer_for_pending_root |
| e5-grant-admin-pending-root | B | 1 | grant_admin_rejects_pending_root |
| e6-renew-no-authority | A | 5 | delegator_cannot_renew_issuer_it_did_not_grant, issuer_cannot_renew_itself, other_issuer_cannot_renew_issuer |
| e7-renew-no-parent-expiry | A | 2 | admin_cannot_renew_sub_beyond_parent_expiry, parent_cannot_renew_sub_beyond_own_expiry |
| e8-renew-suspended-allowed | B | 1 | cannot_renew_suspended_issuer |
| e9-renew-shorten-allowed | B | 2 | renew_rejects_expiry_equal_to_old, renew_rejects_expiry_not_after_old |
| AU-revoke-did-root | B | 2 | admin_cannot_revoke_did, suspended_admin_cannot_revoke_did_root_only |
| RC-max-code | B | 4 | code_8_passes_reason_check_and_stranger_is_stopped_by_authority, did_moderation_lifecycle_writes_code_in_events, max_reason_code_is_8_and_0_to_8_all_… |
| RC-max-code-removed | B | 21 | assert_reason_code_255_aborts_3032, assert_reason_code_9_aborts_3032, authority_reactivate_admin_code_9_aborts_3032_first |
| RH-suspend-notfound | B | 1 | suspending_nonexistent_root_aborts_3018 |
| RH-suspend-revoked | B | 2 | revoked_check_precedes_already_held_check, suspending_revoked_root_aborts_3019 |
| RH-suspend-twice | B | 1 | suspending_twice_aborts_3030 |
| RH-reinstate-not-held | B | 2 | reinstating_twice_aborts_3031, reinstating_unheld_root_aborts_3031 |
| RH-reinstate-no-remove | B | 5 | admin_can_reinstate_root_held_by_root, held_root_can_still_be_revoked_and_stays_held_in_view, reinstate_then_suspend_again_is_allowed |
| RH-suspend-code-not-stored | B | 3 | admin_suspends_then_view_shows_who_when_why, reason_codes_0_to_8_accepted_and_stored, reinstate_then_suspend_again_is_allowed |
| RH-suspend-by-wrong | B | 2 | admin_suspends_then_view_shows_who_when_why, root_can_suspend_and_reinstate |
| TW-valid-to-inclusive | B | 6 | admin_window_from_now_is_closed_by_root_only_and_then_validity_resumes, close_to_equal_now_is_allowed_and_second_window_index_works, closed_window_bo… |
| TW-valid-from-exclusive | B | 6 | admin_add_window_from_zero_stores_now_and_all_fields, closed_window_boundaries_from_inclusive_to_exclusive, open_ended_window_is_infinite |
| TW-valid-to-zero-closed | B | 4 | admin_add_window_from_zero_stores_now_and_all_fields, open_ended_window_is_infinite, root_can_add_window_and_from_equal_now_is_allowed |
| TW-add-from-le-now | B | 5 | admin_add_window_from_equal_now_is_allowed, admin_add_window_from_zero_stores_now_and_all_fields, admin_window_from_now_is_closed_by_root_only_and_th… |
| TW-add-from-unbounded | B | 3 | add_window_from_in_future_aborts_1030, admin_add_window_from_in_future_aborts_1030_not_1001, range_check_precedes_limit_check |
| TW-add-to-gt-from | B | 3 | add_window_to_equal_from_aborts_1030, admin_add_window_from_zero_with_to_not_after_now_aborts_1030, admin_add_window_with_to_not_after_past_from_abor… |
| TW-add-to-unchecked | B | 4 | add_window_to_before_from_aborts_1030, add_window_to_equal_from_aborts_1030, admin_add_window_from_zero_with_to_not_after_now_aborts_1030 |
| TW-max-windows | B | 1 | ninth_window_aborts_1031 |
| TW-max-windows-removed | B | 1 | ninth_window_aborts_1031 |
| TW-add-perm | A | 3 | issuer_cannot_add_window_for_itself, ordinary_user_cannot_add_window_even_for_issuer_without_role, plain_user_add_window_from_zero_aborts_1002 |
| TW-add-role | B | 1 | add_window_for_address_without_role_aborts_1034_before_range |
| TW-close-root-only | A | 4 | admin_cannot_close_a_root_added_window_1001, admin_cannot_close_window, close_permission_precedes_window_lookup |
| TW-close-root-or-admin | B | 4 | admin_cannot_close_a_root_added_window_1001, admin_cannot_close_window, close_permission_precedes_window_lookup |
| TW-close-open-check | B | 2 | p4_root_cannot_extend_closed_window, closing_twice_aborts_1033 |
| TW-close-narrow-removed | B | 4 | p4_root_shortens_far_window_to_now, p4_shorten_to_in_future_aborts_1030, p4_shorten_to_not_after_from_aborts_1030 |
| TW-close-extend-allowed | B | 2 | p4_root_cannot_extend_closed_window, closing_twice_aborts_1033 |
| TW-close-to-le-now | B | 1 | close_to_in_future_aborts_1030 |
| TW-close-to-lt-now | B | 2 | admin_window_from_now_is_closed_by_root_only_and_then_validity_resumes, close_to_equal_now_is_allowed_and_second_window_index_works |
| TW-close-to-gt-from | B | 1 | close_to_equal_from_aborts_1030 |
| TW-close-index | B | 1 | close_index_out_of_range_aborts_1032 |
| TW-close-issuer-found | B | 1 | close_for_issuer_without_windows_aborts_1032 |
| TW-link-perm | B | 1 | ordinary_user_cannot_link_and_permission_precedes_old_eq_new |
| TW-link-old-ne-new | B | 2 | link_to_itself_aborts_1035, old_eq_new_checked_before_role_check |
| TW-link-role | B | 1 | new_without_role_aborts_1034 |
| TW-link-cycle | B | 1 | one_step_cycle_aborts_1035 |
| TW-link-no-overwrite | B | 1 | root_links_and_relinking_overwrites |
| VV-held-false | B | 1 | batch_status_shows_hold_and_root_revocation |
| VV-held-by-zero | B | 1 | batch_status_shows_hold_and_root_revocation |
| VV-exists-true | B | 4 | batch_status_keeps_input_order_and_mixes_known_and_unknown, batch_status_unknown_root_is_default_with_empty_slices, bundle_mixed_unknown_and_known_ro… |
| VV-did-active-true | B | 1 | bundle_shows_issuer_state_after_suspension_and_did_lock |
| VV-bundle-no-unanchored-branch | B | 2 | bundle_mixed_unknown_and_known_roots_issuer_only_for_known, bundle_unknown_root_has_default_entry_and_no_issuer |
| KH-len-old | B | 1 | rotate_old_key_wrong_length |
| KH-len-new | B | 1 | rotate_new_key_wrong_length |
| KH-did-required | B | 2 | rotate_with_suspended_did, rotate_without_did |
| KH-did-any-status | B | 1 | rotate_with_suspended_did |
| KH-fresh-removed | B | 7 | rotate_back_to_native_key_after_outside_rotation, rotate_back_to_previous_key, rotate_to_key_in_history_of_other_address |
| KH-same-key | B | 1 | rotate_to_same_key_after_outside_rotation |
| KH-native-key | B | 1 | rotate_back_to_native_key_after_outside_rotation |
| KH-key-of-other | B | 1 | rotate_to_key_in_history_of_other_address |
| KH-other-did | B | 2 | rotate_to_native_key_of_other_did, rotate_to_native_key_of_suspended_did |
| KH-other-did-active-only | B | 1 | rotate_to_native_key_of_suspended_did |
| KH-limit-removed | B | 1 | rotate_over_limit |
| KH-limit-off-by-one | B | 1 | rotate_up_to_limit_then_refused |
| KH-index-old-missing | B | 2 | find_owner_after_rotation, rotate_after_outside_rotation_records_uncertain_periods |
| KH-index-old-steal | A | 1 | outside_rotation_to_retired_key_of_other_address_keeps_index_owner |
| KH-index-new-missing | B | 1 | find_owner_after_rotation |
| KH-framework-not-called | C | 22 | bundle_multi_uses_anchor_time_for_issuer_key_and_now_for_holder_key, find_owner_after_rotation, first_rotate_after_outside_rotation_keeps_native_key_… |
| KH-applied-check | B | 1 | applied_check_aborts_when_chain_key_differs |
| KH-offer-rotation | B | 1 | rotate_revokes_rotation_capability_offer |
| KH-offer-signer | B | 1 | rotate_revokes_signer_capability_offer |
| KH-event-drift | B | 1 | rotate_after_outside_rotation_records_uncertain_periods |
| KH-drift-last-exact | B | 1 | rotate_after_outside_rotation_records_uncertain_periods |
| KH-drift-current-exact | B | 2 | first_rotate_after_outside_rotation_keeps_native_key_uncertain, rotate_after_outside_rotation_records_uncertain_periods |
| KH-drift-current-from | B | 1 | rotate_after_outside_rotation_records_uncertain_periods |
| KH-no-drift-return | B | 3 | rotate_three_keys_each_valid_only_in_its_period, rotate_twice_in_same_second_both_keys_match_that_second, rotate_up_to_limit_then_refused |
| KH-state-native | B | 1 | outside_rotation_without_history_is_reported_as_drift |
| KH-state-drifted | B | 1 | outside_rotation_after_history_is_reported_as_drift |
| KH-at-from | B | 2 | rotate_three_keys_each_valid_only_in_its_period, rotate_twice_in_same_second_both_keys_match_that_second |
| KH-at-sure | B | 1 | outside_rotation_after_history_is_reported_as_drift |
| KH-check-to-removed | B | 4 | outside_rotation_after_history_is_reported_as_drift, rotate_after_outside_rotation_records_uncertain_periods, rotate_three_keys_each_valid_only_in_it… |
| KH-check-to-exclusive | B | 3 | first_rotate_after_outside_rotation_keeps_native_key_uncertain, rotate_three_keys_each_valid_only_in_its_period, rotate_twice_in_same_second_both_key… |
| KH-check-from-removed | B | 2 | rotate_after_outside_rotation_records_uncertain_periods, rotate_three_keys_each_valid_only_in_its_period |
| KH-check-sure | B | 1 | outside_rotation_after_history_is_reported_as_drift |
| KH-check-inexact-yes | B | 3 | first_rotate_after_outside_rotation_keeps_native_key_uncertain, outside_rotation_after_history_is_reported_as_drift, rotate_after_outside_rotation_re… |
| KH-check-native-missing | B | 1 | first_rotate_after_outside_rotation_keeps_native_key_uncertain |
| KH-check-native-forever | B | 3 | first_rotate_after_outside_rotation_keeps_native_key_uncertain, outside_rotation_after_history_is_reported_as_drift, rotate_three_keys_each_valid_onl… |
| KH-check-onchain-missing | B | 1 | outside_rotation_after_history_is_reported_as_drift |
| KH-check-onchain-always | B | 3 | outside_rotation_after_history_is_reported_as_drift, rotate_after_outside_rotation_records_uncertain_periods, rotate_three_keys_each_valid_only_in_it… |
| KH-find-current-history | B | 2 | find_owner_after_rotation, rotate_after_outside_rotation_records_uncertain_periods |
| KH-find-current-native | B | 1 | outside_rotation_without_history_is_reported_as_drift |
| KH-account-missing | B | 2 | find_owner_after_rotation, no_history_unknown_address_never_aborts |
| KH-history-no-resource | B | 1 | no_resource_views_default |
| KH-find-no-resource | B | 1 | no_resource_views_default |
| DR-has-did-active-only | B | 2 | has_did_covers_every_status, rotate_to_native_key_of_suspended_did |
| VV-keys-holder-zero | B | 1 | bundle_multi_uses_anchor_time_for_issuer_key_and_now_for_holder_key |
| SL-batch-empty | B | 1 | anchor_rejects_count_0 |
| SL-batch-max | B | 2 | anchor_rejects_count_1025, count_is_checked_before_start_mismatch |
| SL-max-batch-256 | B | 4 | batch_of_256_and_batch_of_1024_are_accepted_back_to_back, batch_of_exactly_1024_fills_blocks_up_to_131072_at_the_boundary, revoke_root_range_crossing… |
| SL-max-batch-2048 | B | 2 | anchor_rejects_count_1025, count_is_checked_before_start_mismatch |
| SL-index-range | B | 3 | anchor_past_list_size_aborts_3020, anchor_when_list_is_full_aborts_3020, reissue_rejects_new_index_131072 |
| SL-index-range-edge | B | 2 | anchor_last_single_index_131071_is_accepted, batch_of_exactly_1024_fills_blocks_up_to_131072_at_the_boundary |
| SL-start-mismatch | B | 7 | first_batch_must_start_at_0, reanchoring_a_revoked_batchs_indices_aborts_3033, reissue_rejects_start_not_equal_next_index |
| SL-start-le-next | B | 4 | reanchoring_a_revoked_batchs_indices_aborts_3033, reissue_rejects_start_that_overlaps_existing_indices, reusing_start_0_after_first_batch_aborts_3033 |
| SL-start-ge-next | B | 3 | first_batch_must_start_at_0, reissue_rejects_start_not_equal_next_index, start_above_next_index_leaves_a_gap_and_aborts_3033 |
| SL-next-index-update | C | 13 | anchor_last_single_index_131071_is_accepted, anchor_when_list_is_full_aborts_3020, batch_of_256_and_batch_of_1024_are_accepted_back_to_back |
| SL-allocate-version | B | 2 | reissue_takes_one_index_revokes_old_with_reason_5_and_anchors_new_root, two_consecutive_batches_get_adjacent_ranges_and_share_one_list |
| SL-finish-version | B | 1 | counters_version_and_updated_at_track_changes |
| SL-purpose | B | 3 | get_status_list_rejects_purpose_255_even_without_list, get_status_list_rejects_purpose_2_removed_in_v3, get_status_list_rejects_purpose_3 |
| SL-purpose-swapped | B | 11 | bsl_bit_order_index_0, bsl_bit_order_index_1, bsl_bit_order_index_131071_last |
| SL-status-issued | B | 1 | get_status_distinguishes_issued_from_beyond_next_index |
| SL-revoke-admin-allowed | B | 2 | admin_cannot_revoke_many_of_another_issuers_vcs, admin_cannot_revoke_one_of_another_issuers_vc |
| SL-suspend-admin-removed | B | 2 | admin_can_suspend_but_state_is_untouched_by_denied_revoke, root_can_revoke_one_revoke_many_and_suspend |
| SL-revoke-root-removed | B | 3 | revocation_is_one_way, root_can_revoke_one_revoke_many_and_suspend, root_cleans_up_after_admin_suspended_the_issuer |
| SL-parent-state | A | 2 | parent_with_suspended_did_cannot_revoke_sub_issuer_vc, suspended_parent_cannot_revoke_sub_issuer_vc |
| SL-one-unused | B | 4 | reinstate_one_beyond_next_index_aborts_3026, revoke_one_index_equal_next_index_aborts_3026, revoke_one_u64_max_index_aborts_3026 |
| SL-one-already-revoked | B | 3 | reinstate_one_on_revoked_aborts_3004, revoke_one_twice_aborts_3004, suspend_one_on_revoked_aborts_3004 |
| SL-one-suspend-twice | B | 1 | suspend_one_twice_aborts_3027 |
| SL-one-reinstate-not-suspended | B | 2 | reinstate_one_twice_aborts_3034, reinstate_one_when_not_suspended_aborts_3034 |
| SL-one-list-not-found | B | 4 | list_existence_is_checked_before_permission, reinstate_one_without_list_aborts, revoke_one_without_list_aborts |
| SL-many-list-not-found | B | 3 | reinstate_many_without_list_aborts, revoke_many_without_list_aborts, suspend_many_without_list_aborts |
| SL-one-reason-code | B | 3 | status_list_reinstate_one_code_9_aborts_3032_first, status_list_revoke_one_code_9_aborts_3032_first, status_list_suspend_one_code_9_aborts_3032_first |
| SL-many-reason-code | B | 3 | status_list_reinstate_many_empty_batch_code_9_aborts_3032_first, status_list_revoke_many_empty_batch_code_9_aborts_3032_first, status_list_suspend_ma… |
| SL-many-batch-check | B | 8 | batch_is_checked_before_list_exists, reinstate_many_rejects_batch_of_1025, reinstate_many_rejects_descending_indices |
| SL-many-empty-no-event | B | 1 | many_on_only_unusable_entries_changes_nothing_and_emits_nothing |
| SL-many-event-reason | B | 2 | admin_can_suspend_but_state_is_untouched_by_denied_revoke, already_revoked_index_is_skipped_in_many |
| SL-one-event-changed | B | 3 | admin_can_suspend_but_state_is_untouched_by_denied_revoke, admin_reinstates_suspended_index, issuer_revokes_own_vc_event_lists_index_and_reason |
| SL-skip-unused | B | 2 | many_on_only_unusable_entries_changes_nothing_and_emits_nothing, revoke_many_skips_beyond_next_index_and_event_lists_only_changed |
| SL-reissue-reason-5 | B | 1 | reissue_takes_one_index_revokes_old_with_reason_5_and_anchors_new_root |
| SL-reissue-suspended | B | 1 | reissue_rejects_old_vc_suspended |
| SL-reissue-revoked | B | 2 | reissue_rejects_old_vc_already_revoked, reissue_second_time_on_same_old_vc_aborts |
| SL-reissue-used | B | 2 | reissue_rejects_old_index_equal_next_index, reissue_rejects_old_index_never_issued |
| SL-range-suspended-not-cleared | B | 2 | revoke_root_range_crossing_a_2048_bit_block_boundary, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_rest |
| SL-range-suspended-count | B | 2 | revoke_root_range_crossing_a_2048_bit_block_boundary, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_rest |
| SL-range-revoked-count | B | 4 | revoke_root_of_single_index_batch_touches_exactly_that_bit, revoke_root_range_crossing_a_2048_bit_block_boundary, revoke_root_unaligned_range_flips_r… |
| SL-range-changed-count | B | 2 | revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_re… |
| SL-range-chunk-boundary | B | 1 | revoke_root_range_crossing_a_2048_bit_block_boundary |
| SL-range-newly-total | B | 2 | revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_re… |
| SL-fill-popcount | B | 2 | revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_re… |
| SL-fill-clear-popcount | B | 2 | revoke_root_range_crossing_a_2048_bit_block_boundary, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_rest |
| SL-fill-mask-tail | B | 4 | revoke_root_of_single_index_batch_touches_exactly_that_bit, revoke_root_range_crossing_a_2048_bit_block_boundary, revoke_root_unaligned_range_flips_r… |
| SL-fill-clear-op | B | 2 | revoke_root_range_crossing_a_2048_bit_block_boundary, revoke_root_unaligned_range_flips_range_clears_suspended_and_spares_the_rest |
| SL-slice-shift | B | 1 | batch_status_offset_3_count_10_hand_computed |
| SL-slice-trailing-bits | B | 2 | batch_status_second_batch_slice_is_relative_to_its_own_start, batch_status_shows_hold_and_root_revocation |
| SL-slice-extra-byte | B | 1 | n2_slice_start_2045_count_3_next_byte_in_next_chunk |
| SL-slice-nolist-len | B | 1 | n2_bit_slices_for_issuer_without_list_are_zero_and_sized_by_bytes |
| SL-slice-swapped | B | 5 | batch_status_after_root_revoke_counts_cleared_suspended_bits, batch_status_offset_3_count_10_hand_computed, batch_status_second_batch_slice_is_relati… |
| SL-slice-chunk-seg | B | 1 | batch_status_slice_across_a_2048_block_boundary |
| VA-root-len | B | 3 | anchor_rejects_empty_root, anchor_rejects_root_of_31_bytes, anchor_rejects_root_of_33_bytes |
| VA-vc-type | B | 3 | anchor_rejects_multi_bit_vc_type, anchor_rejects_undefined_vc_type_bit, anchor_rejects_zero_vc_type |
| VA-vc-type-multibit | B | 1 | anchor_rejects_multi_bit_vc_type |
| VA-count-check | B | 3 | anchor_rejects_count_0, anchor_rejects_count_1025, count_is_checked_before_start_mismatch |
| VA-root-dup | A | 2 | anchor_rejects_duplicate_root_same_issuer, anchor_rejects_root_already_anchored_by_another_issuer |
| VA-issuer-active | A | 11 | anchor_rejects_account_without_did, anchor_rejects_issuer_whose_delegation_expired, anchor_rejects_issuer_whose_did_is_suspended |
| VA-allocate-removed | C | 30 | anchor_last_single_index_131071_is_accepted, anchor_past_list_size_aborts_3020, anchor_records_root_range_and_emits_event_without_holder |
| VA-root-count | B | 5 | anchor_records_root_range_and_emits_event_without_holder, anchor_still_works_just_before_expiry, failed_anchor_with_wrong_start_leaves_next_index_and… |
| VA-reissue-root-len | B | 1 | reissue_rejects_root_of_wrong_length |
| VA-reissue-vc-type | B | 1 | reissue_rejects_multi_bit_vc_type |
| VA-reissue-root-dup | B | 1 | reissue_rejects_root_already_anchored |
| VA-reissue-count-one | B | 3 | reissue_by_parent_replaces_sub_issuer_vc_into_parents_own_list, reissue_chain_each_old_index_revoked_once_and_counts_exact, reissue_takes_one_index_r… |
| VA-revoke-root-reason | B | 1 | vc_anchor_revoke_root_code_9_aborts_3032_first |
| VA-revoke-root-no-range | B | 6 | revoke_root_does_not_free_indices_next_batch_continues_after_it, revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so, revoke_ro… |
| VA-revoke-root-range-short | B | 5 | revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so, revoke_root_of_single_index_batch_touches_exactly_that_bit, revoke_root_ra… |
| VA-revoke-root-range-start | B | 6 | revoke_root_does_not_free_indices_next_batch_continues_after_it, revoke_root_of_already_fully_revoked_range_changes_zero_and_event_says_so, revoke_ro… |
| VA-revoke-root-record-reason | B | 1 | root_revokes_whole_root_record_event_and_view |
| VA-revoke-root-record-by | B | 1 | root_revokes_whole_root_record_event_and_view |
| VA-get-root-swapped | B | 8 | anchor_records_root_range_and_emits_event_without_holder, batch_of_256_and_batch_of_1024_are_accepted_back_to_back, batch_of_exactly_1024_fills_block… |
| e2-revoke-keeps-suspended-bit | B | 4 | many_and_one_paths_give_same_counters, reinstate_many_skips_not_suspended_and_revoked_entries, revoke_many_mixed_suspended_and_active_indices_counts_… |
| AU-suspend-admin-self | B | 1 | admin_cannot_suspend_itself_1018 |
| AU-suspend-admin-root | A | 1 | admin_cannot_suspend_root_1018 |
| AU-suspend-admin-not-active | B | 1 | suspend_already_suspended_admin_aborts_1010 |
| AU-reactivate-admin-1024 | B | 2 | reactivate_active_admin_aborts_1024, reactivate_twice_aborts_1024 |
| AU-approve-admin-suspended | A | 1 | suspended_admin_cannot_approve_issuer |
| AU-approve-delegation-admin-record | B | 1 | n4_delegator_cannot_make_a_former_admin_a_sub_issuer |
| AU-code-suspend-admin | B | 1 | authority_suspend_admin_code_9_aborts_3032_first |
| AU-code-reactivate-admin | B | 1 | authority_reactivate_admin_code_9_aborts_3032_first |
| AU-code-revoke-admin | B | 1 | authority_revoke_admin_code_9_aborts_3032_first |
| AU-code-set-issuer-status | B | 4 | authority_reactivate_issuer_code_9_aborts_3032_first, authority_revoke_issuer_code_9_aborts_3032_first, authority_suspend_issuer_code_9_aborts_3032_f… |
| AU-code-suspend-did | B | 1 | authority_suspend_did_code_9_aborts_3032_first |
| AU-code-reactivate-did | B | 1 | authority_reactivate_did_code_9_aborts_3032_first |
| AU-code-revoke-did | B | 1 | authority_revoke_did_code_9_aborts_3032_first |
| AU-page-limit-zero | B | 1 | get_roles_paginated_rejects_zero_limit |
| AU-page-limit-max | B | 1 | get_roles_paginated_rejects_limit_above_200 |
| AU-roster-propose-root | B | 3 | v2_propose_root_bumps_roster_version, overview_counters_and_roster_version_follow_a_chain_of_operations, overview_transfer_of_root_is_reflected |
| AU-roster-accept-root | B | 2 | v2_accept_root_bumps_roster_version, overview_transfer_of_root_is_reflected |
| AU-roster-cancel-root | B | 1 | v2_cancel_root_transfer_bumps_roster_version |
| AU-roster-renew | B | 1 | overview_counters_and_roster_version_follow_a_chain_of_operations |
| AU-roster-shift-status | B | 2 | overview_counters_and_roster_version_follow_a_chain_of_operations, overview_reapproved_issuer_counts_only_current_record_per_address |
| AU-count-from-not-decremented | B | 6 | root_revokes_suspended_admin_directly_and_counters_move_3_to_2, root_revoking_did_of_a_suspended_admin_revokes_the_role_too, grant_admin_again_after_… |
| AU-count-to-not-incremented | C | 117 | admin_cannot_reactivate_admin, cannot_renew_revoked_issuer, cannot_renew_sub_whose_parent_is_revoked |
| AU-shift-did-vs-issuer | B | 9 | root_revokes_suspended_admin_directly_and_counters_move_3_to_2, root_revoking_did_of_a_suspended_admin_revokes_the_role_too, grant_admin_again_after_… |
| DR-roster-register | B | 4 | overview_counters_and_roster_version_follow_a_chain_of_operations, overview_reapproved_issuer_counts_only_current_record_per_address, overview_self_s… |
| DR-roster-update | B | 1 | v2_update_did_document_bumps_roster_version |
| DR-roster-status | B | 2 | overview_counters_and_roster_version_follow_a_chain_of_operations, overview_self_suspend_and_takeover_move_counters_and_bump_version_each_time |
| DR-count-from-not-decremented | B | 2 | overview_counters_and_roster_version_follow_a_chain_of_operations, overview_self_suspend_and_takeover_move_counters_and_bump_version_each_time |
| TW-roster-add | B | 1 | v2_add_window_bumps_roster_version |
| TW-roster-close | B | 1 | v2_close_window_bumps_roster_version |
| TW-roster-link | B | 1 | v2_link_successor_bumps_roster_version |
| VV-overview-no-trust-window | B | 3 | v2_add_window_bumps_roster_version, v2_close_window_bumps_roster_version, v2_link_successor_bumps_roster_version |
| VV-overview-no-did-version | B | 4 | overview_counters_and_roster_version_follow_a_chain_of_operations, overview_reapproved_issuer_counts_only_current_record_per_address, overview_self_s… |
| VV-overview-no-role-version | B | 3 | overview_counters_and_roster_version_follow_a_chain_of_operations, overview_reapproved_issuer_counts_only_current_record_per_address, overview_transf… |
| VV-overview-admin-swapped | B | 1 | overview_counters_and_roster_version_follow_a_chain_of_operations |
| VV-overview-batch-count | B | 1 | overview_counters_and_roster_version_follow_a_chain_of_operations |
| TW-add-non-root-from | B | 5 | p4_admin_add_window_with_any_nonzero_to_aborts_1001, p4_admin_add_window_with_far_to_aborts_1001, admin_add_window_from_one_aborts_1001 |
| TW-add-admin-to-zero | B | 2 | p4_admin_add_window_with_any_nonzero_to_aborts_1001, p4_admin_add_window_with_far_to_aborts_1001 |
| TW-add-admin-from-now | B | 3 | admin_add_window_from_one_aborts_1001, admin_add_window_in_the_past_aborts_1001, admin_add_window_one_second_in_the_past_aborts_1001 |
| TW-add-from-zero-now | B | 4 | admin_add_window_from_zero_stores_now_and_all_fields, admin_add_window_from_zero_with_to_not_after_now_aborts_1030, admin_window_from_now_is_closed_b… |
| TW-add-admin-limit | B | 2 | v1_admin_third_window_after_root_window_still_aborts, v1_admin_third_window_for_same_issuer_aborts |
| TW-add-admin-limit-3 | B | 2 | v1_admin_third_window_after_root_window_still_aborts, v1_admin_third_window_for_same_issuer_aborts |
| TW-add-admin-limit-root-counted | B | 2 | v1_admin_third_window_after_root_window_still_aborts, v1_admin_third_window_for_same_issuer_aborts |
| TW-add-admin-limit-count | B | 1 | v1_root_made_window_does_not_count_against_admin_limit |
| TW-link-old-role | B | 1 | old_issuer_must_have_role_too |
| TW-link-overwrite-admin | B | 1 | n1_admin_cannot_overwrite_existing_successor |
| TW-link-overwrite-nobody | B | 1 | root_links_and_relinking_overwrites |
| RH-suspend-perm | B | 4 | issuer_cannot_suspend_own_root, ordinary_user_cannot_suspend, permission_is_checked_before_root_existence |
| RH-reinstate-perm | B | 2 | issuer_cannot_reinstate_held_root, ordinary_user_cannot_reinstate_and_permission_precedes_not_held |
| RH-suspend-error-code | B | 4 | issuer_cannot_suspend_own_root, ordinary_user_cannot_suspend, permission_is_checked_before_root_existence |
| RH-reinstate-error-code | B | 2 | issuer_cannot_reinstate_held_root, ordinary_user_cannot_reinstate_and_permission_precedes_not_held |
| RH-suspend-code-check | B | 1 | reason_code_9_aborts_before_permission_check |
| TW-add-code-check | B | 1 | add_window_code_9_aborts_before_permission |
| VV-multi-roots-limit | B | 1 | bundle_rejects_17_roots |
| VV-multi-roots-limit-17 | B | 1 | bundle_rejects_17_roots |
| VV-batch-limit | B | 1 | batch_status_rejects_65_roots |
| VV-recipients-limit | B | 1 | recipients_rejects_65_addresses |
| VV-roles-limit | B | 1 | roles_rejects_65_addresses |
| VV-multi-dedupe-issuer | B | 4 | bundle_accepts_exactly_16_roots_and_lists_the_issuer_once, bundle_carries_windows_successor_and_valid_at_anchor_per_root, bundle_many_roots_of_one_is… |
| VV-multi-dedupe-seen | B | 4 | bundle_accepts_exactly_16_roots_and_lists_the_issuer_once, bundle_carries_windows_successor_and_valid_at_anchor_per_root, bundle_many_roots_of_one_is… |
| VV-multi-unanchored-issuer | B | 2 | bundle_mixed_unknown_and_known_roots_issuer_only_for_known, bundle_unknown_root_has_default_entry_and_no_issuer |
| VV-multi-issuer-of-holder | B | 8 | bundle_absolute_values_for_one_root_and_native_keys, bundle_accepts_exactly_16_roots_and_lists_the_issuer_once, bundle_carries_windows_successor_and_… |
| VV-multi-valid-at-zero | B | 1 | bundle_carries_windows_successor_and_valid_at_anchor_per_root |
| VV-multi-valid-at-held | B | 1 | bundle_carries_windows_successor_and_valid_at_anchor_per_root |
| VV-multi-valid-at-holder | B | 1 | bundle_carries_windows_successor_and_valid_at_anchor_per_root |
| VV-multi-key-at-now | B | 1 | bundle_multi_uses_anchor_time_for_issuer_key_and_now_for_holder_key |
| VV-multi-key-of-holder | B | 1 | bundle_multi_uses_anchor_time_for_issuer_key_and_now_for_holder_key |
| VV-multi-unanchored-default | B | 2 | bundle_mixed_unknown_and_known_roots_issuer_only_for_known, bundle_unknown_root_has_default_entry_and_no_issuer |
| VV-multi-unanchored-window | B | 2 | bundle_mixed_unknown_and_known_roots_issuer_only_for_known, bundle_unknown_root_has_default_entry_and_no_issuer |
| VV-multi-holder-active | B | 8 | bundle_accepts_exactly_16_roots_and_lists_the_issuer_once, bundle_carries_windows_successor_and_valid_at_anchor_per_root, bundle_many_roots_of_one_is… |
| VV-multi-key-history-flag | B | 1 | bundle_multi_uses_anchor_time_for_issuer_key_and_now_for_holder_key |
| VV-batch-bits-swapped | B | 5 | batch_status_after_root_revoke_counts_cleared_suspended_bits, batch_status_offset_3_count_10_hand_computed, batch_status_second_batch_slice_is_relati… |
| VV-batch-bits-empty | B | 16 | batch_status_absolute_values_for_fresh_batch, batch_status_after_root_revoke_counts_cleared_suspended_bits, batch_status_keeps_input_order_and_mixes_… |
| VV-info-active | B | 1 | bundle_shows_issuer_state_after_suspension_and_did_lock |
| VV-info-windows | B | 1 | bundle_carries_windows_successor_and_valid_at_anchor_per_root |
| VV-info-successor-of-holder | B | 1 | bundle_carries_windows_successor_and_valid_at_anchor_per_root |
| VV-info-delegation-hash | B | 1 | bundle_sub_issuer_carries_parent_and_delegation_evidence |
| VV-identity-is-root | B | 2 | identity_of_root_with_did_adds_did_fields, identity_of_root_without_did_is_root_active_admin_and_can_delegate |
| VV-identity-can-delegate | B | 4 | identity_of_admin_across_active_suspended_revoked, identity_of_issuer_delegator_and_sub_issuer, identity_of_root_with_did_adds_did_fields |
| VV-identity-issuer-active | B | 4 | identity_of_admin_across_active_suspended_revoked, identity_of_issuer_delegator_and_sub_issuer, identity_of_root_with_did_adds_did_fields |
| VV-identity-admin-active | B | 5 | identity_of_admin_across_active_suspended_revoked, identity_of_issuer_delegator_and_sub_issuer, identity_of_issuer_when_expired_suspended_revoked_or_… |
| VV-identity-did-active | B | 3 | identity_of_issuer_when_expired_suspended_revoked_or_did_locked, identity_of_root_without_did_is_root_active_admin_and_can_delegate, identity_of_unkn… |
| VV-recipients-did-active | B | 1 | recipients_report_did_state_per_address_in_input_order |
| VV-role-brief-admin-first | B | 1 | roles_pick_live_admin_over_dead_issuer_and_dead_admin_over_nothing |
| VV-role-brief-issuer-first | B | 3 | roles_cover_admin_issuer_sub_issuer_and_unknown, roles_pick_live_admin_over_dead_issuer_and_dead_admin_over_nothing, roles_report_suspended_admin_as_… |
| VV-dashboard-did-active | B | 1 | dashboard_of_unknown_address_is_default |
| VV-dashboard-role-exists | B | 1 | dashboard_of_unknown_address_is_default |
| VV-dashboard-window-count | B | 1 | dashboard_tracks_next_index_counters_windows_successor_and_version |
| VV-dashboard-successor | B | 1 | dashboard_tracks_next_index_counters_windows_successor_and_version |
| VV-dashboard-counts | B | 1 | dashboard_tracks_next_index_counters_windows_successor_and_version |

### 1.2 Go (tính cả `G-mig-*`)

Cột ca bắt: dòng FAIL đầu tiên của bộ test (bộ test theo loại nằm ở `engine/backend.py`); mục `unit-Go` ghi tên test Go.

| mục | nhóm | ca bắt |
|---|---|---|
| G-u64s-arg | A | FAIL C31 S-02 danh sach chi so trong giao dich ([i4]) khac van bang khai ([v4, v5]) |
| G-self-recheck | A | FAIL G22 giao dich dung nhung chuoi CHUA khoa (dry); FAIL G23 tu khoa dung |
| G-step6-advisory | B | FAIL Văn bằng của đơn vị bị thu hồi VẪN hợp lệ cho tới khi được xem xét |
| G-envelope-issuer | A | FAIL B8-T10 (P3) phong bì không có issuer là người nhận |
| G-gateway-guard | A | FAIL (5) GET /ipfs/<cid> cua blob chia se kieu cu (chen thang CSDL) => 404 (gateway khong phuc vu); FAIL (5) GET /ipfs/<cid> cua phong bi van bang (c… |
| G-step7-merkle | A | FAIL Bản đã ký nhưng lá Merkle không thuộc gốc: bước toàn vẹn HỎNG đúng ở bằng chứng (chữ ký vẫn khớp) |
| G-step7-root | A | FAIL V7 get_batch_status loi |
| G-p3-no-retry | B | FAIL P2 is_active_issuer 429 x2 roi OK: /verify xanh, buoc 6 passed, DUNG 3 loi goi (la 1), cho 0 ms; FAIL P3 is_active_issuer LUON 429: dung 3 loi g… |
| G-p3-sem-cap | B | FAIL P10b 6 /verify dong thoi (12 VC): tat ca 200 overallValid, dong thoi toi fullnode <= 4 (la 12) va >= 2 (de bai do khong vo nghia) |
| G-share-revoke-delete | B | FAIL (3) Sau thu hoi: hang share_blobs KHONG con |
| VPR-once | B | FAIL (1) nop lan hai => 409; FAIL (1) doc dung bi mat => dung ban ma cua lan nop DAU |
| VPR-read-keeps-row | B | FAIL (1) doc xong hang bi xoa khoi CSDL; FAIL (1) doc lai => 404 |
| VPR-open-cap | B | FAIL (6) 50 hop dau duoc mo, hop thu 51 => 429; FAIL (6) doc khi chua co tra loi khong tra cho |
| SL-serve-before-valid | B | --- FAIL: TestSignedStatusNotServedBeforeValidFrom (0.00s) |
| VPR-create-auth | B | === Yeu cau xac minh: hop tra loi mu tren http://localhost:4111/api === |
| G-share-nostore-get | B | FAIL (1) GET /verify/share/:token 200 co Cache-Control chua no-store; FAIL (2c) 404 token la co Cache-Control no-store |
| G-gd4-ack-hash | B | FAIL (4) Ack SAI bi mat => 403; FAIL (4) ...va khong doi trang thai (delivered_at van NULL) |
| G-gd4-vp-cap20 | B | FAIL POST /verify/share/{token} — VP 21 văn bằng; FAIL POST /verify/share/{token}/record — VP 21 văn bằng |
| G-gd5-e3-no-prevcheck | B | FAIL (E3d) xoa hang giua 3 |
| G-role-err-promote | B | --- FAIL: TestResolveRole_ChainFailureKeepsDBRole (0.00s) |
| G-holder-only | A | FAIL issuer gọi GET /holder/shares; FAIL admin gọi GET /holder/shares |
| G-d2-update | B | FAIL H18b ... va chi muc (CSDL) cung 'revoked' cho moi hang cua goc (RevokeByMerkleRoot) |
| G-approval-type-guard | B | FAIL GET /approvals/{cid} của chứng thư dạng phẳng cũ (type chuỗi, chèn thẳng CSDL); FAIL GET /approvals/{cid} của DID Document |
| G-didupd-did-match | B | FAIL DID của người khác |
| G-didupd-version-lt | A | FAIL D12 /did/update: phat lai CUNG giao dich |
| G-sd-digest-match | B | --- FAIL: TestCheckVectors (0.00s) |
| G-di-vm-check | B | --- FAIL: TestVerifyRejects (0.00s) |
| G-didupd-allowed-keys | B | FAIL khoá cấp cao lạ (service); FAIL expectedVersion lệch chỉ mục (2 khi hiện tại 1) |
| G-time-until-eq | B | --- FAIL: TestTimeProblem (0.00s) |
| G-unclaimed-disable | B | FAIL (6) quet after=seq(2020-03) tra DUNG hang dau thang (seq = mark+1); FAIL (6) quet after=seq(2020-04) tra DUNG hang dau thang (seq = mark+1) |
| G-marks-seq | B | FAIL (6) 2020-03 (chi hang 23:30 UTC ngay 31/3): seq = seq(hang) - 1; FAIL (6) 2020-04 (00:30 UTC ngay 1/4 va 15/4): seq = min(seq) - 1 (lech UTC: 00… |
| G-purge-unc-no-clear | B | FAIL (7) pOld (chua nhan): phong bi da xoa => credentials.content_hash = '' (truoc: 0xf9169aec...); FAIL (7) T0 2020: phong bi da xoa => credentials.… |
| G-purge-exp-clears-all | B | FAIL (7) pNew (3 ngay): phong bi con => content_hash KHONG bi dung; FAIL (7) pEdge (4d23h): phong bi con => content_hash KHONG bi dung |
| G-schema-unclaimed-idx | B | FAIL (8) idx_vc_envelopes_unclaimed ton tai tren vc_envelopes(created_at) WHERE delivered_at IS NULL (nap schema lan dau); FAIL (8) sau khi chay lai,… |
| G-rc-u8-nocompare | B | --- FAIL: TestArgMatchesU8 (0.00s) |
| G-rc-u8-string-reject | B | --- FAIL: TestArgMatchesU8 (0.00s) |
| G-roster-filter | B | FAIL R6 loc ?status=expired chi tra cac don vi qua han (co pe) |
| G-roster-active-is-total | B | FAIL R7b /admin/overview roster.issuers.active = so don vi 'active' (< tong khi co don vi bi tam ngung/thu hoi) |
| G-roster-no-invalidate | B | FAIL R7c sau mot yeu cau ghi thanh cong, roster doc lai chuoi ngay (pa vua bi tam ngung: 'suspended') |
| G-r143-expired-case | B | FAIL R143 B1 /issuer/stats: expired = 3 (v3, v4, v5; hết hạn thắng thu hồi/tạm ngưng); FAIL R143 B1 /issuer/stats: active = 2 (v0 + 1 cấp thêm; KHÔNG… |
| G-r143-roleexp-500 | B | FAIL R10 R143-B5 get_role loi (abort); FAIL R11 R143-B5 fullnode 500 cho get_role |
| G-r143-batch-limit-cap | B | FAIL R143 GET /issuer/batches: limit=21 (tran 20) => 400 nhac limit; FAIL R143 GET /issuer/batches: limit=100 (tran cua tuyen khac) => 400 nhac limit |
| G-sl-signature | A | --- FAIL: TestSignedStatusRejects (0.04s); --- FAIL: TestSignedStatusRejects/người_khác_ký (0.00s) |
| G-sl-bomb | B | --- FAIL: TestInflateStatusListBounded (0.05s) |
| G-sl-post-bits | A | FAIL C1 bit lech chuoi (giau chi so 3 da thu hoi); FAIL C4 khong ca nao o tren duoc luu |
| G-sl-stale-served | B | FAIL E2 ban ky cu khong che luot thu hoi moi qua 5 giay dem; FAIL E3 ban khong ky mang bit thu hoi moi |
| G-sl-no-invalidate | B | FAIL D3 GET tra ban ky NGAY, khong doi het dem 5 giay; FAIL D4 ben ngoai kiem chu ky va doc dung bit (3, 77 = 1; 4, 76 = 0) |
| G-kr-old-session-lives | B | FAIL B4 phien mo bang khoa cu het hieu luc, phien moi dung duoc; FAIL B5 tuyen khac cung tu choi phien cu, noi ro ly do |
| G-kr-register-any-key | B | FAIL D1 khoa khong thuoc dia chi |
| G-kr-issuer-any-time | A | --- FAIL: TestIssuerKeysAt (0.00s); --- FAIL: TestIssuerKeysAt_RotatedOutside (0.00s) |
| G-batch-event | B | FAIL C26 revoke_many: v1 da bi thu hoi tren chuoi truoc do (su kien changed=[i2]) |
| G-batch-recheck | A | --- FAIL: TestChangeVCStatusMatrixHTTP (0.87s); --- FAIL: TestChangeVCStatusMatrixHTTP/giao_dich_da_cu_(bit_tren_chuoi_khac)_=>_409 (0.08s) |
| G-free-used-bit | B | --- FAIL: TestIssuerStatusNext (0.06s) |
| G-p1-role-cache-err | B | --- FAIL: TestV3GetIdentityFreshErrorsAreNotCached (0.00s); --- FAIL: TestV3GetIdentityErrorsAreNotCached (0.00s) |
| G-p2-revokeroot-recheck | A | --- FAIL: TestAdminRevokeRootRequiresRevokedOnChain (0.06s); --- FAIL: TestAdminRevokeRootRequiresRevokedOnChain/chuoi_chua_thu_hoi_=>_409,_khong_doi… |
| G-batch-skip-revoked | B | --- FAIL: TestCanApply (0.00s) |
| G-gd5-e1-first-only | C | FAIL kiểm khô lô 2 mục hỏng |
| G-role-no-root | B | --- FAIL: TestResolveRole_UnchangedDoesNotWrite (0.00s) |
| G-d1-did-root | B | --- FAIL: TestCouncilOnlyDeniedUsesCouncilMessage (0.20s); --- FAIL: TestCouncilOnlyDeniedUsesCouncilMessage/online:_admin_thu_hoi_DID_=>_403_cau_cou… |
| G-renew-sender | A | --- FAIL: TestVerifyTransactionArgsOrderAndReasons (0.02s); --- FAIL: TestVerifyTransactionArgsOrderAndReasons/sai_sender_dang_rut_gon (0.00s) |
| G-renew-recheck | A | FAIL A19b giao dich dung nhung chuoi CHUA gia han (dry) |
| G-pin-deleg-array | B | --- FAIL: TestIsDelegationCredential (0.00s) |
| G-rc-upper | B | --- FAIL: TestAdminStatusRoute (1.35s); --- FAIL: TestAdminStatusRoute/hinh_dang:_reason_chu_=>_400_truong_la;_thieu/sai_reasonCode;_status_la;_tuyen… |
| G-rc-lower | B | --- FAIL: TestParseReasonCode (0.00s) |
| G-rc-stored-text | C | --- FAIL: TestAdminStatusRoute (1.64s); --- FAIL: TestAdminStatusRoute/tam_ngung_boi_quan_tri_vien_KHAC:_200,_chi_muc_ha_ve_holder,_nhat_ky_admin.sus… |
| G-rc-arg-bytes | C | --- FAIL: TestChangeVCStatusMatrixHTTP (0.42s); --- FAIL: TestChangeVCStatusMatrixHTTP/don_vi_tu_thu_hoi:_200,_ghi_chi_chi_muc_+_nhat_ky (0.03s) |
| G-roster-parent-lost | B | --- FAIL: TestRosterClassifyCycleIsParentLost (0.00s) |
| G-roster-per-address | C | [unit-Go] FAIL; FAIL github.com/vnu-trust/backend-go/internal/handlers 600.019s |
| G-roster-expired | B | FAIL R5 roster 'issuers' tu chuoi: active / suspended / revoked / expired / did_inactive / parent_lost dung tung dia chi; FAIL R6 loc ?status=expired… |
| G-roster-list-err | B | --- FAIL: TestReadRosterRawUnreadablePageIsUpstream (0.00s) |
| G-roster-admins-open | B | FAIL admin xem admins |
| G-r143-batch-per-vc-calls | B | --- FAIL: TestLoadBatchStatusesDedupesRoots (0.00s) |
| G-r143-rein-coded-suspendfn | B | FAIL C12 quan tri vien kich hoat lai van bang tam ngung; FAIL C14b ... va kich hoat lai |
| G-kr-old-key-logs-in | B | --- FAIL: TestConfirmLoginKey (0.03s); --- FAIL: TestConfirmLoginKey/khoá_cũ_sau_khi_đổi,_chỉ_mục_chưa_cập_nhật (0.00s) |
| G-kr-holder-old-key | B | --- FAIL: TestHolderKeyProblem (0.00s) |
| V3-fn-revoke-one | C | --- FAIL: TestChangeVCStatusMatrixHTTP (0.77s); --- FAIL: TestChangeVCStatusMatrixHTTP/don_vi_tu_thu_hoi:_200,_ghi_chi_chi_muc_+_nhat_ky (0.07s) |
| V3-fn-suspend-many | B | FAIL C19 tam ngung 3 van bang bang suspend_many (dich vu sap xep tang dan); FAIL C22 V2 phat lai giao dich suspend_many CU khi chuoi da doi (v3 thu h… |
| V3-fn-revoke-root | B | --- FAIL: TestAdminRevokeRootRequiresRevokedOnChain (0.05s); --- FAIL: TestAdminRevokeRootRequiresRevokedOnChain/chuoi_chua_thu_hoi_=>_409,_khong_doi… |
| V3-ms-success | A | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.02s); --- FAIL: TestV3MultisigRejectsDerivedViolations/giao_dich_ngoai_that_bai (0.00s) |
| V3-ms-type | B | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.02s); --- FAIL: TestV3MultisigRejectsDerivedViolations/khong_phai_multisig_payload (0.00s) |
| V3-ms-sender | A | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.01s); --- FAIL: TestV3MultisigRejectsDerivedViolations/sender_giao_dich_khac_actor (0.00s) |
| V3-ms-failed-event | B | --- FAIL: TestV3MultisigRejectsRealFixtures (0.00s); --- FAIL: TestV3MultisigRejectsDerivedViolations (0.01s) |
| V3-ms-succeeded-missing | B | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.01s); --- FAIL: TestV3MultisigRejectsDerivedViolations/khong_co_su_kien_Succeeded (0.00s) |
| V3-ms-event-account | B | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.02s); --- FAIL: TestV3MultisigRejectsDerivedViolations/su_kien_Succeeded_cua_multisig_khac (0.00s) |
| V3-ms-fn | B | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.01s); --- FAIL: TestV3MultisigRejectsDerivedViolations/ham_sai (0.00s) |
| V3-ms-args | A | --- FAIL: TestV3MultisigRejectsDerivedViolations (0.01s); --- FAIL: TestV3MultisigRejectsDerivedViolations/tham_so_sai (0.00s) |
| V3-ms-notms | B | --- FAIL: TestV3VerifyMultisigTxRootIsSingleWallet (0.00s) |
| V3-ms-invalidate | B | --- FAIL: TestV3VerifyMultisigTxInvalidatesCaches (0.00s) |
| V3-ms-owners-cached | A | --- FAIL: TestV3VerifyMultisigTxIgnoresCachedOwners (0.00s) |
| V3-ms-errorcode | B | --- FAIL: TestV3MultisigOtherFailuresStay502 (5.32s); --- FAIL: TestV3MultisigOtherFailuresStay502/400_than_fixture_40,_error_code_khac (0.00s) |
| V3-ms-view-502 | B | --- FAIL: TestV3MultisigOtherFailuresStay502 (2.71s); --- FAIL: TestV3MultisigOtherFailuresStay502/500 (0.00s) |
| V3-council-root-self | B | --- FAIL: TestAdminRevokeRootRequiresRevokedOnChain (0.07s); --- FAIL: TestAdminRevokeRootRequiresRevokedOnChain/chuoi_chua_thu_hoi_=>_409,_khong_doi… |
| V3-council-notms | B | --- FAIL: TestCouncilRouteRootIsSingleWallet (1.82s); --- FAIL: TestCouncilRouteRootIsSingleWallet/admin_thuong_khi_root_la_vi_don_=>_403_(khong_phai… |
| V3-staff-council | C | --- FAIL: TestAdminStatusRoute (1.38s); --- FAIL: TestAdminStatusRoute/tam_ngung_boi_hoi_dong_(multisig)_=>_200 (0.08s) |
| V3-council-msg | B | --- FAIL: TestRequireOnChainRole (0.01s); --- FAIL: TestRequireOnChainRole/council:_admin_thuong_=>_403_thong_diep_hoi_dong;_owner_=>_qua (0.00s) |
| V3-assert-root | C | --- FAIL: TestAdminStatusRoute (1.31s); --- FAIL: TestAdminStatusRoute/active_/_revoked_boi_quan_tri_vien_khong_phai_hoi_dong_=>_403 (0.03s) |
| V3-assert-admin-status | C | --- FAIL: TestAdminStatusRoute (2.07s); --- FAIL: TestAdminStatusRoute/active_/_revoked_boi_quan_tri_vien_khong_phai_hoi_dong_=>_403 (0.05s) |
| V3-assert-delegation-bit | C | --- FAIL: TestCouncilOnlyDeniedUsesCouncilMessage (0.46s); --- FAIL: TestCouncilOnlyDeniedUsesCouncilMessage/online:_admin_cap_bit_uy_quyen_(mask_33)… |
| V3-suspend-admin-mode | C | --- FAIL: TestAdminStatusRoute (1.36s); --- FAIL: TestAdminStatusRoute/tam_ngung_boi_quan_tri_vien_KHAC:_200,_chi_muc_ha_ve_holder,_nhat_ky_admin.sus… |
| V3-admin-status-mode | C | --- FAIL: TestAdminStatusRoute (1.34s); --- FAIL: TestAdminStatusRoute/active_/_revoked_boi_quan_tri_vien_khong_phai_hoi_dong_=>_403 (0.03s) |
| V3-admin-self | C | --- FAIL: TestAdminStatusRoute (1.64s); --- FAIL: TestAdminStatusRoute/tu_minh_=>_400,_khong_cham_chuoi_them (0.28s) |
| V3-admin-self-multisig | B | --- FAIL: TestP4MultisigExecutorMayTargetSelf (0.04s) |
| P4-write-key-compare | A | --- FAIL: TestP4WriteRouteRejectsSessionOfRotatedKey (0.05s) |
| P4-login-down-known-ok | A | --- FAIL: TestConfirmLoginKey (0.01s); --- FAIL: TestConfirmLoginKey/chuỗi_im_lặng,_khoá_đã_ghi_danh (0.00s) |
| P4-register-current-key | A | --- FAIL: TestP4RegisterEntityRejectsStaleKeyOfActiveDID (0.10s) |
| V3-expectrole | C | --- FAIL: TestAdminStatusRoute (1.54s); --- FAIL: TestAdminStatusRoute/kich_hoat_lai_boi_hoi_dong:_200_khi_chuoi_dung_la_active;_409_khi_giao_dich_da… |
| V3-route-type | C | --- FAIL: TestAdminStatusRoute (1.54s); --- FAIL: TestAdminStatusRoute/tam_ngung_boi_hoi_dong_(multisig)_=>_200 (0.05s) |
| V3-route-verify | C | --- FAIL: TestAdminStatusRoute (1.47s); --- FAIL: TestAdminStatusRoute/tam_ngung_boi_hoi_dong_(multisig)_=>_200 (0.05s) |
| V3-route-read-twice | B | FAIL A7b DEM: ghi quyen doc giao dich tu chuoi DUNG 1 lan (by_hash); FAIL A20b DEM: gia han doc giao dich tu chuoi DUNG 1 lan (by_hash) |
| V3-route-council-mode | B | FAIL A2 S-02 grant_admin dung cho dia chi khac; FAIL A37 root (vi don) kich hoat lai admin |
| V3-root-offline-null | B | --- FAIL: TestOfflineAuthorityRootOwnersThresholdNull (0.09s) |
| V3-root-single-owner | B | FAIL A43 ... root (vi don): isOwner true, callerIsRoot true; FAIL Z4 GET /admin/authority/root: root = W, owners null, isOwner true (root vi don) |
| V3-vc-council-only | A | --- FAIL: TestAuthorizeVCStatusMatrix (0.02s); --- FAIL: TestAuthorizeVCStatusMatrix/multisig_boi_nguoi_ngoai_hoi_dong_(admin) (0.00s) |
| V3-vc-self-reinstate | B | --- FAIL: TestAuthorizeVCStatusMatrix (0.03s); --- FAIL: TestAuthorizeVCStatusMatrix/don_vi_KHONG_tu_kich_hoat_lai (0.00s) |
| V3-vc-admin-revoke | A | --- FAIL: TestAuthorizeVCStatusMatrix (0.02s); --- FAIL: TestAuthorizeVCStatusMatrix/admin_thu_hoi_VC_don_vi_khac (0.00s) |
| V3-vc-parent-any | B | --- FAIL: TestAuthorizeVCStatusMatrix (0.02s); --- FAIL: TestAuthorizeVCStatusMatrix/admin_thu_hoi_VC_don_vi_khac (0.00s) |
| V3-vc-parent-reinstate | A | --- FAIL: TestAuthorizeVCStatusMatrix (0.01s); --- FAIL: TestAuthorizeVCStatusMatrix/cap_tren_KHONG_kich_hoat_lai (0.00s) |
| V3-vc-root-signer | B | --- FAIL: TestAuthorizeVCStatusMatrix (0.02s); --- FAIL: TestAuthorizeVCStatusMatrix/root_vi_don_thu_hoi_bang_giao_dich_thuong (0.00s) |
| V3-vc-event-issuer | A | --- FAIL: TestChangeVCStatusMatrixHTTP (1.52s); --- FAIL: TestChangeVCStatusMatrixHTTP/su_kien_lech_ma_ly_do_hoac_hanh_dong_=>_400,_khong_ghi (0.36s) |
| V3-vc-strict-revoked | C | --- FAIL: TestChangeVCStatusMatrixHTTP (0.98s); --- FAIL: TestChangeVCStatusMatrixHTTP/don_vi_tu_thu_hoi:_200,_ghi_chi_chi_muc_+_nhat_ky (0.07s) |
| V3-vc-strict-suspend | B | FAIL C28 tam ngung van bang DANG tam ngung |
| V3-vc-strict-reinstate | B | FAIL C29 kich hoat lai van bang DANG active |
| V3-vc-sort | B | FAIL C19 tam ngung 3 van bang bang suspend_many (dich vu sap xep tang dan); FAIL C20 revoke_many: muc da thu hoi (v0) bi hop dong bo qua |
| V3-vc-one-arg | C | --- FAIL: TestChangeVCStatusMatrixHTTP (0.61s); --- FAIL: TestChangeVCStatusMatrixHTTP/don_vi_tu_thu_hoi:_200,_ghi_chi_chi_muc_+_nhat_ky (0.07s) |
| V3-vc-max1024 | B | --- FAIL: TestVCManyBodyShape (0.00s) |
| V3-vc-one-issuer | B | FAIL C30 lo gom van bang cua HAI don vi |
| V3-reg-count-max | C | --- FAIL: TestCheckBatchOnline (0.48s); --- FAIL: TestCheckBatchOnline/thu_tu_dai/items_400_truoc_moi_cham_chuoi;_truong_la;_phan_quyen (0.08s) |
| V3-reg-end-bound | C | --- FAIL: TestCheckBatchOnline (0.93s); --- FAIL: TestCheckBatchOnline/thu_tu_dai/items_400_truoc_moi_cham_chuoi;_truong_la;_phan_quyen (0.11s) |
| V3-reg-dup | C | --- FAIL: TestRegisterBatch (1.33s); --- FAIL: TestRegisterBatch/hop_le:_201,_ghi_vc_batches_voi_dai_+_thoi_diem_neo_lay_tu_chuoi (0.10s) |
| V3-reg-event-range | B | --- FAIL: TestV3EventsFromRealTransactions (0.00s) |
| V3-reg-event-root | B | --- FAIL: TestV3EventsFromRealTransactions (0.00s) |
| V3-reg-onchain-missing | C | --- FAIL: TestRegisterBatch (0.63s); --- FAIL: TestRegisterBatch/get_root_lech_=>_409_(giao_dich_co_that_nhung_khong_phai_thu_sap_ghi) (0.20s) |
| V3-reg-onchain-issuer | B | --- FAIL: TestRegisterBatch (1.07s); --- FAIL: TestRegisterBatch/get_root_lech_=>_409_(giao_dich_co_that_nhung_khong_phai_thu_sap_ghi) (0.33s) |
| V3-reg-onchain-revoked | C | --- FAIL: TestRegisterBatch (3.10s); --- FAIL: TestRegisterBatch/get_root_lech_=>_409_(giao_dich_co_that_nhung_khong_phai_thu_sap_ghi) (1.25s) |
| V3-reg-offline-next | B | --- FAIL: TestCheckBatchOnline (0.73s); --- FAIL: TestCheckBatchOnline/start_lech_so_voi_next_index_cua_chuoi_=>_409_dung_cau (0.12s) |
| V3-up-count-max | C | --- FAIL: TestCheckBatchOnline (0.74s); --- FAIL: TestCheckBatchOnline/thu_tu_dai/items_400_truoc_moi_cham_chuoi;_truong_la;_phan_quyen (0.09s) |
| V3-up-dup-id | C | --- FAIL: TestCheckBatchOnline (0.66s); --- FAIL: TestCheckBatchOnline/muc_loi_o_vi_tri_k_=>_problems[0].index_==_k;_gom_ca_hai_loi;_khong_ghi (0.07s) |
| V3-up-dup-index | C | FAIL statusIndex trùng trong yêu cầu |
| V3-up-range-high | C | --- FAIL: TestCheckBatchOnline (0.30s); --- FAIL: TestCheckBatchOnline/muc_loi_o_vi_tri_k_=>_problems[0].index_==_k;_gom_ca_hai_loi;_khong_ghi (0.04s) |
| V3-up-merkle | C | --- FAIL: TestCheckBatchOnline (1.14s); --- FAIL: TestCheckBatchOnline/muc_loi_o_vi_tri_k_=>_problems[0].index_==_k;_gom_ca_hai_loi;_khong_ghi (0.20s) |
| V3-up-envelope | C | FAIL kiểm khô lô 2 mục hỏng |
| V3-up-index-used | C | --- FAIL: TestUploadBatchItems (0.76s); --- FAIL: TestUploadBatchItems/tai_phan_dau_201,_tai_lai_CUNG_muc_200_khong_doi,_khac_=>_409 (0.09s) |
| V3-up-own-batch | B | --- FAIL: TestUploadBatchItems (0.63s); --- FAIL: TestUploadBatchItems/lo_cua_nguoi_khac_/_chua_dang_ky_=>_404 (0.06s) |
| V3-up-problems | C | --- FAIL: TestUploadBatchItems (0.70s); --- FAIL: TestUploadBatchItems/tai_phan_dau_201,_tai_lai_CUNG_muc_200_khong_doi,_khac_=>_409 (0.10s) |
| V3-roster-version-key | C | --- FAIL: TestRosterCacheFollowsRosterVersion (0.00s) |
| V3-roster-key-compare | C | --- FAIL: TestRosterCacheFollowsRosterVersion (0.00s) |
| V3-roster-admin-kind | C | --- FAIL: TestRosterCacheFollowsRosterVersion (0.00s) |
| V3-batchstatus-chunk | B | --- FAIL: TestV3GetBatchStatusFromFixture (0.00s); --- FAIL: TestV3GetBatchStatuses130IsThreeSequentialCalls (0.00s) |
| V3-identity-nocache | B | --- FAIL: TestV3GetIdentityFreshBypassesWarmCache (0.00s); --- FAIL: TestV3GetIdentityFreshWritesCache (0.01s) |
| V3-status-version-cache | B | --- FAIL: TestStatusListCachedByVersion (0.13s) |
| V3-gettx-502 | B | --- FAIL: TestGetTransactionDistinguishesNotFoundFromUnreadable (2.70s); --- FAIL: TestGetTransactionDistinguishesNotFoundFromUnreadable/429:_loi_Ups… |
| V3-lookup-502 | B | --- FAIL: TestLookupTxHashFullnodeErrorIs502 (3.23s); --- FAIL: TestLookupTxHashFullnodeErrorIs502/429 (1.66s) |
| V3-catalog-delete-where | B | --- FAIL: TestIssuerMajorsIsolationBetweenIssuers (0.18s) |
| V3-catalog-max | B | --- FAIL: TestIssuerMajorsPutValidation (0.17s); --- FAIL: TestIssuerMajorsPutValidation/201_muc (0.03s) |
| V3-catalog-code | B | --- FAIL: TestIssuerMajorsPutValidation (0.11s); --- FAIL: TestIssuerMajorsPutValidation/code_8_chu_so (0.02s) |
| M17-reissue-bo-CA-HAI-kiem-chuoi | A | FAIL F6 giao dich dung nhung chuoi CHUA ghi (dry); FAIL F7 van bang cu khong ton tai |
| P3o-check-no-start | B | --- FAIL: TestCheckBatchOnline (0.60s); --- FAIL: TestCheckBatchOnline/start_lech_so_voi_next_index_cua_chuoi_=>_409_dung_cau (0.13s) |
| P3o-check-no-mask | B | --- FAIL: TestCheckBatchOnline (0.41s); --- FAIL: TestCheckBatchOnline/vcType_ngoai_mat_na_=>_403_(truoc_start_lech);_loai_trong_mat_na_qua (0.06s) |
| P3o-check-writes-db | B | --- FAIL: TestCheckBatchOnline (0.62s); --- FAIL: TestCheckBatchOnline/hop_le_200_ok:true;_khong_ghi_mot_hang_nao (0.06s) |
| P3o-ba-no-dedupe | B | --- FAIL: TestEntitiesByAddress (0.28s); --- FAIL: TestEntitiesByAddress/trung_=>_mot_muc;_khong_co_=>_null;_khop_tuyen_don (0.07s) |
| P3o-ba-per-address-query | B | --- FAIL: TestEntitiesByAddress (0.22s); --- FAIL: TestEntitiesByAddress/dung_MOT_truy_van_SQL_du_1,_3_hay_128_dia_chi_(khong_tang_theo_so_muc) (0.07… |
| P3o-ba-cap-129 | B | --- FAIL: TestEntitiesByAddress (0.29s); --- FAIL: TestEntitiesByAddress/loi_400_khong_cham_CSDL (0.15s) |
| V3-login-cached-read | B | --- FAIL: TestLoginChainCallsDoNotGrow (0.00s); --- FAIL: TestLoginNewKeyImmediatelyAfterRotateIgnoresWarmCache (0.20s) |
| V3-identity-fresh-uses-cache | B | --- FAIL: TestV3GetIdentityFreshBypassesWarmCache (0.00s); --- FAIL: TestV3GetIdentityFreshErrorsAreNotCached (0.00s) |
| V3-identity-fresh-no-cache-write | B | --- FAIL: TestV3GetIdentityFreshWritesCache (0.00s); --- FAIL: TestV3GetIdentityFreshErrorsAreNotCached (0.00s) |
| G-mig-challenge-once | A | FAIL M-AUTH-1 phát lại nonce+chữ ký đã dùng |
| G-mig-auth-signature | A | FAIL M-AUTH-2 chữ ký từ khoá khác (đúng nonce) |
| G-mig-jwt-signature | A | FAIL M-AUTH-3 JWT đúng |
| G-mig-lookup-address | B | FAIL M-LOOKUP-1 tra địa chỉ ví đã có DID |
| G-mig-lookup-unknown | B | FAIL M-LOOKUP-2 định danh không nhận diện được |
| G-mig-stats-dids | B | FAIL M-LOOKUP-3 GET /stats công khai |
| G-mig-didsave-owner | A | FAIL M-DID-1 DID đúng dạng nhưng của người khác |
| G-mig-offline-issuer-blocked | A | FAIL Issuer cấp lô 1 VC (gốc Merkle + chữ ký + phong bì); FAIL P3: phong bì ở hộp thư (mở theo thẻ + ackSecret) là bản mã — không lộ mã SV, tên văn b… |
| G-mig-cid-nonempty | B | FAIL M-DID-2 documentCid rỗng |

## 2. TS

Một lượt `engine/frontend.py` (mốc từng bộ trước, rồi từng mục). `BI-BAT` = bộ có ít nhất một ca FAIL/LOI thật; ca bắt là các dòng FAIL/LOI đầu tiên in ra.

| mục | nhóm | kết quả | ca bắt |
|---|---|---|---|
| a_vault_no_verifyProof | A | BI-BAT | FAIL Merkle proof sai => nem, store khong doi ; FAIL Merkle root sai => nem, store khong doi |
| b_vault_fixed_aad | B | BI-BAT | FAIL hang ket giai ma duoc khi AAD = row.id ; FAIL AAD co dinh 'x' => giai ma THAT BAI (AAD khong duoc la hang so) |
| b2_vault_no_aad_no_idcheck | A | BI-BAT | FAIL hang ket giai ma duoc khi AAD = row.id ; FAIL AAD co dinh 'x' => giai ma THAT BAI (AAD khong duoc la hang so) |
| c_verify_no_issuer_sig | A | BI-BAT | LOI Chu ky issuer gia (ky bang khoa khac, khoa cong khai van cua issuer) => nhom issuer co phep passed=false, overallValid=false -> overallValid=true… |
| d_verify_null_is_ok | A | BI-BAT | LOI F3: goi gon null => overallValid khac true -> true ; LOI F3: goi gon null => khong phep nao thanh false (chi null), overallValid=null -> [] |
| e_verify_no_subject_eq | A | BI-BAT | LOI VC cua nguoi khac trong VP (subject.id != vp.holder, vp ky lai hop le) => nhom validity co phep passed=false, overallValid=false -> overallValid=… |
| f_verify_no_revoked_bit | A | BI-BAT | LOI Bit revoked => nhom validity co phep passed=false, overallValid=false -> overallValid=true; nhom thieu: validity; checks=[] ; LOI authentic: VC 0… |
| g_seal_holder_kid_is_address | B | BI-BAT | FAIL kid holder dang ^0x[0-9a-f]{32}$ (128 bit, khong phai dia chi 256 bit) → kid=0x4a5542951d499995101673ded5df8d62037178bea7f4cf13b0ac627e12bdd467 … |
| h_inbox_no_local_tag_match | B | BI-BAT | FAIL (a) ket qua: received=1, failed=0 → {"received":1,"failed":[{"reason":"Máy chủ từ chối mở một phong bì (bí mật xác nhận không khớp)"},{"reason":… |
| i1_inbox_ack_ignores_put_failure | B | BI-BAT | FAIL (c) co 1 loi, con tro = '1' (dung truoc muc Y) → failed=0 cursor=3 ; FAIL (c) lan sau thu lai tu Y: scan after=1, het loi, con tro = '3', ket du… |
| i2_inbox_ack_before_put | B | BI-BAT | FAIL (a) dung 1 POST ack, ackSecret dung va keep == true (gia tri truyen vao) → {"ackSecret":"0x51b83bb87f97507eee1e92887d9c0dfef31ad2f88e01a514ef70e… |
| j_inbox_keep_always_true | B | BI-BAT | FAIL (b) chi tai muc moi D; ack keep == false ; FAIL (b) keep khong bi co dinh: hai lan goi cho hai gia tri khac nhau |
| l1_chain_no_race_only_abort | B | BI-BAT | FAIL A1 view (POST /view, doc): reject trong han (<= 1500 ms) -> khong reject trong 3000 ms (treo) ; FAIL A2 waitForTx (by_hash, doc): reject trong h… |
| l2_chain_no_timer | B | BI-BAT | FAIL A1 view (POST /view, doc): reject trong han (<= 1500 ms) -> khong reject trong 3000 ms (treo) ; FAIL A2 waitForTx (by_hash, doc): reject trong h… |
| m1_inbox_no_ackSecret_recheck | B | BI-BAT | FAIL (h2) loi 'Phong bi khong mo duoc bang vi nay' (dung ly do), received=0 → {"received":0,"failed":[{"vcId":"urn:uuid:c2d7aa16-bc61-4fd5-9d56-651f8… |
| m2_inbox_batch_1 | B | BI-BAT | FAIL (g) tong loi goi mang <= 2*ceil(N/50) + so trang scan + 2 = 9 (cu ~241) → thuc te=241 (scan=1) ; FAIL (h) mo ca bon muc bang MOT loi goi open-ba… |
| m3_verify_no_evidence_vctype_eq | B | BI-BAT | LOI C-1: evidence.vcType=4 != root.vcType=1 => co phep "loai van bang" khong-advisory passed=false -> khong co phep nao hong; overallValid=true ; LOI… |
| m4_verify_issuer_did_not_advisory | B | BI-BAT | LOI A3: DID issuer khong active => phep 'DID don vi cap con hoat dong' la advisory, passed=false -> {"group":"issuer","name":"Đơn vị cấp còn được tin… |
| m5_verify_no_fast_fail | B | BI-BAT | LOI 429(d2): 429 den sau 2,3 s (> FAST_FAIL_MS) => tra null va KHONG thu lai (1 loi goi) -> ket qua=null; rootCalls=4; 11983 ms ; LOI 429(d2): khong … |
| n2_verify_indices_advisory | B | BI-BAT | LOI W1 3 văn bằng cùng gốc, chỉ số trong dải ⇒ 3 phép 'Chỉ số trạng thái hợp lệ' (validity, không advisory), đều passed=true -> [{"group":"validity",… |
| o2_chaindown_not_on_exhausted_retries | B | BI-BAT | LOI ngu giua cac lan thu: lenh goi dang ngu thoat ngay khi cau dao bat (tong 7 lan goi fetch, khong phai 8) -> 8 lan goi |
| o3_chaindown_on_first_error | A | BI-BAT | LOI 429 hai lan roi thanh cong => van overallValid=true (con thu lai) -> overallValid=null [{"group":"integrity","name":"Chữ ký người trình bày","pas… |
| q1_qr_link_no_key | B | BI-BAT | LOI D1 buildShareLink dung dinh dang -> https://vnu-trust.example/verify/-fyvLqKDy8XBqwTki-Jlsb--DZs9zNr6 ; LOI D2 link ket thuc bang '#k='+khoa nguy… |
| q2_qr_no_traversal_check | B | BI-BAT | LOI B4 tu choi: /verify/a/b -> KHONG nem loi ; LOI B4 tu choi: ..%2F -> KHONG nem loi |
| q3_qr_key_from_query | B | BI-BAT | LOI B4 tu choi: k o query, khong o fragment -> KHONG nem loi ; LOI B4 tu choi: k o query (ca thieu fragment) -> KHONG nem loi |
| q4_qr_no_verify_prefix | B | BI-BAT | LOI B4 tu choi: /verify/a/b -> KHONG nem loi ; LOI B4 tu choi: /admin/verify/x -> KHONG nem loi |
| q5_qr_filename_no_filter | B | BI-BAT | LOI C2 ten tep chi [A-Za-z0-9._-] -> vnu-trust-share-ab/../c\.png |
| q6_share_fixed_key | B | BI-BAT | LOI F1 cung VP hai lan: khoa khac ; LOI F2 cung VP hai lan: iv khac |
| r1_verify_authentic_ignores_issuer | B | BI-BAT | LOI authentic: chu ky issuer VC 1 sai => VC 1 false, VC 0 true -> [true,true] ; LOI authentic: goc do dia chi khac neo => moi VC false |
| r2_verify_authentic_ignores_vp | A | BI-BAT | LOI authentic: chu ky holder sai (loi cap VP) => moi VC false |
| r3_verify_authentic_null_is_true | B | BI-BAT | LOI authentic: chuoi khong tra loi getRoot => null (khong phai true) |
| r5_verify_fact_hash_wrong_object | A | BI-BAT | LOI Hop le (2 VC) => overallValid=true -> [{"group":"integrity","name":"Văn bằng khớp gốc Merkle","passed":false,"detail":"Bằng chứng Merkle không dẫ… |
| s1_vault_accept_without_check | B | BI-BAT | FAIL acceptPending hash sai => nem loi, KHONG vao holder, van o pending ; FAIL acceptPending phong bi cua vi khac => nem loi 'Khong giai ma duoc', va… |
| s2_vault_pending_unreadable | B | BI-BAT | FAIL pending: put hop le => nam o list('pending'), KHONG o list('holder') ; FAIL pending: put KHONG kiem (phong bi/hash sai van cat de nguoi hoc thay… |
| s3_vault_holder_keeps_pending | B | BI-BAT | FAIL acceptPending hop le => vao holder, roi khoi pending ; FAIL sao luu mang theo ngan cho: nhap lai du 1 holder + 2 pending, khong tu choi -> {"imp… |
| s4_inbox_ignores_declined | B | BI-BAT | FAIL (p4) muc da tu choi khong quay lai ngan cho, van duoc ack ; FAIL (p5) reackAll ack ca ket (1) va ngan cho (1 con lai), keep=true → {"acked":3,"g… |
| s5_inbox_ignores_into | B | BI-BAT | FAIL (p1) 3 muc vao ngan cho (ke ca Merkle sai, khong giai ma duoc), khong muc nao vao ket, khong loi → {"received":1,"failed":[{"vcId":"urn:uuid:5e8… |
| s6_inbox_duplicate_pending | B | BI-BAT | FAIL (p3) dong bo lai: muc da co (ket hoac ngan cho) khong cat lai, received=0, van ack 3 → {"received":2,"failed":[]} ; FAIL (p4) muc da tu choi kho… |
| s7_inbox_reack_skips_pending | B | BI-BAT | FAIL (p5) reackAll ack ca ket (1) va ngan cho (1 con lai), keep=true → {"acked":1,"gone":0,"failed":[]} |
| t1_present_drops_issuer_key | B | BI-BAT | LOI presentationPayload: ban trinh bay tu dung => overallValid=true, moi VC authentic -> [{"group":"issuer","name":"Chữ ký của đơn vị cấp","passed":f… |
| t2_present_holderproof_wrong_value | B | BI-BAT | LOI presentationPayload: ban trinh bay tu dung => overallValid=true, moi VC authentic -> [{"group":"integrity","name":"Chữ ký người trình bày","passe… |
| u1_name_no_hash_compare | A | BI-BAT | LOI ten don vi: doc bị sửa tên (băm lệch) => passed=false, detail dung nguyen van -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: Truo… |
| u2_name_no_subject_compare | B | BI-BAT | LOI ten don vi: subject khác đơn vị cấp => passed=false, detail dung nguyen van -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: Trường… |
| u2b_name_no_type_compare | B | BI-BAT | LOI ten don vi: type sai => passed=false, detail dung nguyen van -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: Trường Đại học Công n… |
| u3_name_no_approvedBy_compare | B | BI-BAT | LOI ten don vi: issuerAddress ≠ approvedBy => passed=false, detail dung nguyen van -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: Trư… |
| u4_name_empty_ok | B | BI-BAT | LOI ten don vi: name toàn khoảng trắng => passed=false, detail dung nguyen van -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: (UET-01… |
| u4b_name_missing_ok | B | BI-BAT | LOI ten don vi: thiếu name => passed=false, detail dung nguyen van -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: (UET-01).","adv":tr… |
| u5_name_info_null_is_true | B | BI-BAT | LOI ten don vi: info null (chuỗi không trả lời) => passed=null, detail dung nguyen van -> {"p":true,"d":"Không đọc được chuỗi để kiểm chứng thư phê d… |
| u5b_name_doc_null_is_true | B | BI-BAT | LOI ten don vi: doc null (không tải được) => passed=null, detail dung nguyen van -> {"p":true,"d":"Không tải được chứng thư phê duyệt để đối chiếu.",… |
| u7b_name_no_doc_cache | B | BI-BAT | LOI ten don vi: 2 VC cung don vi => getIssuerInfo 0 lan (v3: trong goi gon), getBundleMulti 1 lan, getApprovalDoc dung 1 lan -> 0/1/2 |
| u8_name_no_empty_cid_check | B | BI-BAT | LOI ten don vi: cid rỗng => passed=false, detail dung nguyen van -> {"p":null,"d":"Không tải được chứng thư phê duyệt để đối chiếu.","adv":true,"g":"… |
| v117_s1_revoked_before_wrong_holder | B | BI-BAT | LOI uu tien: wrong-holder thang revoked -> {"urn:uuid:31de1968-f014-4469-a71d-4fb3774f3cec":{"state":"revoked","label":"Đã bị thu hồi","reason":"Văn … |
| v117_s2_tampered_own_only | B | BI-BAT | LOI statusOf: chu ky nguoi giu sai (integrity cua ban trinh bay) => moi VC 'tampered' -> {"urn:uuid:d2115fa0-fad4-40ad-b459-1ebc17dae4ce":{"state":"v… |
| v117_s3a_unauthorized_includes_vp | B | BI-BAT | LOI statusOf thuan: phep issuer=false cua ban trinh bay khong lam VC 'unauthorized' -> {"state":"unauthorized","label":"Không do đơn vị có quyền cấp"… |
| v117_s3b_no_unknown_branch | B | BI-BAT | LOI statusOf 3 chua kiem duoc (getRoot null) => unknown / "Chưa kiểm được với chuỗi" -> {"state":"unknown","label":"Chưa kiểm được với chuỗi","reason… |
| v117_s4a_root_missing_no_batch_scope | B | BI-BAT | LOI scope [goc khong ton tai]: moi phep co scope dung bang dac ta -> [["Gốc Merkle do đơn vị cấp neo trên chuỗi","credential"],["Gốc Merkle do đơn vị… |
| v117_s4b_root_anchor_no_batch_scope | B | BI-BAT | LOI scope [exists, hop le]: moi phep co scope dung bang dac ta -> [["Gốc Merkle do đơn vị cấp neo trên chuỗi","credential"],["Gốc Merkle do đơn vị cấ… |
| v117_s4c_root_revoked_no_batch_scope | B | BI-BAT | LOI scope [exists, hop le]: moi phep co scope dung bang dac ta -> [["Gốc Merkle chưa bị thu hồi","credential"],["Gốc Merkle chưa bị thu hồi","credent… |
| v117_s5_issuer_trusted_no_issuer_scope | B | BI-BAT | LOI scope [exists, hop le]: moi phep co scope dung bang dac ta -> [["Đơn vị cấp còn được tin cậy","credential"],["Đơn vị cấp còn được tin cậy","crede… |
| v117_s6a_batch_key_no_issuer | B | BI-BAT | LOI scope [exists, hop le]: scopeKey = dia chi don vi (issuer), goc/dia chi (batch), khong co o presentation/credential -> [["Gốc Merkle do đơn vị cấ… |
| v117_s6b_batch_key_not_lowercased | B | BI-BAT | LOI scopeKey batch: goc viet HOA van ha thuong -> 0x79C5D384A4B0E68D5B2348CD21B08BED3BBA98D9632730946B3F3AAD602EF09E/0x67c34ecee4cc930fbc58f79372abe9… |
| v117_s7_merge_ignores_detail | B | BI-BAT | LOI mergeChecks: 1 trong 3 co detail khac => TACH thanh 3 dong rieng (merged=false, moi dong 1 vcId) -> [[true,3]] |
| v117_s8_summary_counts_all_valid | B | BI-BAT | LOI summarizeStates tu bao cao that: '1/3 văn bằng hợp lệ · 1 đã bị thu hồi · 1 đang bị tạm ngưng' -> 3/3 văn bằng hợp lệ · 1 đã bị thu hồi · 1 đang … |
| p120_d_no_did_memo | B | BI-BAT | LOI B3 hasActiveDid: lần 1 nút lỗi => null; lần 2 hỏi lại => true (null không bị đệm); lần 3 dùng đệm: tới nút đúng 2 lần -> a=null b=true c=true toi… |
| p120_f_cache_null_did | B | BI-BAT | LOI B3 hasActiveDid: lần 1 nút lỗi => null; lần 2 hỏi lại => true (null không bị đệm); lần 3 dùng đệm: tới nút đúng 2 lần -> a=null b=null c=null toi… |
| p120_g_cache_null_list | B | BI-BAT | LOI B4 getStatusList: lần 1 nút lỗi => null; lần 2 hỏi lại => 16384 byte (null không bị đệm); lần 3 dùng đệm: tới nút đúng 2 lần -> a=null b=undefine… |
| r121_a_check_error_is_match | B | BI-BAT | FAIL C4 fullnode không nối được ⇒ cả bốn unknown (không bao giờ match) -> match,match,match,match ; FAIL C4 fullnode 5xx ⇒ cả bốn unknown (không bao … |
| r121_b_grantedby_from_other_input | B | BI-BAT | FAIL D2 (r121_b) lần gọi có rootAdmin+delegator+prevProfile: grantedBy === approvedBy của bản ghi (A(a)) |
| r121_d_noRole_abort_not_null | B | BI-BAT | FAIL C0 abort 2006 (không có vai trò) ⇒ null ; FAIL C0 get_role v3: địa chỉ không có vai trò (JSON thật, abort) ⇒ null |
| r121_e_needs_ignores_grantedAt | B | BI-BAT | FAIL N3 lệch grantedAt ⇒ cần |
| di_a_verify_merkle_no_strip | B | BI-BAT | LOI DI to hop VC moi x VP moi => overallValid=true -> [{"group":"integrity","name":"Văn bằng khớp gốc Merkle","passed":false,"detail":"Bằng chứng Mer… |
| di_b_checkcredential_no_strip | B | BI-BAT | FAIL VC có proof nhúng: hash tính trên VC bỏ proof → không báo lệch hash |
| di_c_hashdata_order_swapped | B | BI-BAT | FAIL V2 hashData = proofHash ‖ docHash == combinedHashJCS ; FAIL V2 hashData bỏ qua 'proof' trong tài liệu (ký trên bản đã có proof cho cùng kết quả) |
| di_d_no_verificationmethod_check | A | BI-BAT | FAIL X5 verificationMethod của DID khác -> Chữ ký không khớp nội dung ; FAIL X5 verificationMethod đúng DID nhưng #key-2 -> Chữ ký không khớp nội dung |
| di_e_no_proofpurpose_check | B | BI-BAT | FAIL R2 VP đã ký không qua được kiểm với purpose assertionMethod ; FAIL X4 proofPurpose sai (authentication cho VC) -> Chữ ký không khớp nội dung |
| di_f_no_evidence_proofvalue_eq | B | BI-BAT | LOI DI evidence.proofValue != proof.proofValue => nhom issuer co phep passed=false, overallValid=false -> overallValid=true; thieu=issuer; [] ; LOI D… |
| di_g_no_holderproof_eq | B | BI-BAT | LOI DI holderProof != vp.proof.proofValue => nhom integrity co phep passed=false, overallValid=false -> overallValid=true; thieu=integrity; [] ; LOI … |
| di_h_vc_branch_never_di | B | BI-BAT | LOI DI to hop VC moi x VP moi: fact 'Dạng chữ ký' cua don vi cap = "W3C Data Integrity (eddsa-jcs-2022)" (moi VC) -> ["Chữ ký tách rời (bản cũ)","Chữ… |
| di_i_vc_branch_any_proof | B | BI-BAT | LOI DI proof.type khac DI => di duong cu tren tai lieu bo proof => overallValid=true -> [{"group":"issuer","name":"Chữ ký của đơn vị cấp","passed":fa… |
| di_k_no_created_check | B | BI-BAT | FAIL X3 created sai dạng (không có múi giờ) -> Chữ ký không khớp nội dung |
| di_l_jcs_no_undefined_guard | B | BI-BAT | FAIL J1 undefined lồng sâu ném lỗi ; FAIL J1 createProof với undefined trong thân ném lỗi (không ký nội dung bị bỏ âm thầm) |
| vd_a_title_no_trusted_gate | B | BI-BAT | LOI tieu de (A1): khong trusted -> chi nhan loai 'Bằng cử nhân', khong nganh, khong name -> Bằng Cử nhân CNTT ; LOI tieu de (A1): mac dinh (khong tha… |
| vd_b_description_no_trusted_gate | B | BI-BAT | LOI mo ta: khong trusted -> null du co description |
| vt_a_vaulttitle_no_extra | B | BI-BAT | LOI tieu de: van bang cu co ': ngành' -> Bằng cử nhân ; LOI tieu de: chung chi (16) trusted, khong name -> kem ten chung chi |
| vt_b_vaulttitle_transcript_extra | B | BI-BAT | LOI vaultTitle: bang diem (8) chi nhan, khong kem nganh -> Bảng điểm: CNTT |
| vt_c_title_trusted_not_vault | B | BI-BAT | LOI tieu de: van bang cu co ': ngành' -> Bằng cử nhân ; LOI tieu de: chung chi (16) trusted, khong name -> kem ten chung chi |
| t1_card_includes_presentation | B | BI-BAT | LOI ownChecksOf: phep presentation (du co vcId) bi loai khoi the: own = [phep credential], nhom Toan ven = true -> [["Chữ ký của đơn vị cấp","Chữ ký … |
| t1_card_authentic_wiring | B | BI-BAT | LOI 2b-c chuoi null: authentic=null, contentNote 'unknownIssuer', the 'unknown', nhom Don vi cap 'chua kiem duoc' (null) -> [{"urn:uuid:c28ba2c6-684a… |
| t1_card_vponly_flag | B | BI-BAT | LOI 2b-b van bang gia: authentic=false, the 'unauthorized', nhom Don vi cap khong dat (false), contentNote 'notAuthentic' -> [{"urn:uuid:b035dabd-9fa… |
| t1_card_vponly_only_integrity | B | BI-BAT | LOI 2b-b van bang gia: authentic=false, the 'unauthorized', nhom Don vi cap khong dat (false), contentNote 'notAuthentic' -> [{"urn:uuid:493cb9b2-0fd… |
| t1_card_title_ignores_trusted | B | BI-BAT | LOI 2b-a VP hong chu ky: tieu de = nhan loai tu chuoi 'Bằng cử nhân' (khong name, khong nganh), mo ta null du VC co name/description -> ["Bằng cử nhâ… |
| t1_card_verified_when_untrusted | B | BI-BAT | LOI 2b-a VP hong chu ky: noi dung AN: authentic=false, contentNote 'vpOnly', dong don vi 'claimed' (chua xac thuc) theo vc.issuer -> [{"urn:uuid:691e… |
| t1_groupof_no_bad_priority | B | BI-BAT | LOI 2b-b van bang gia: authentic=false, the 'unauthorized', nhom Don vi cap khong dat (false), contentNote 'notAuthentic' -> [{"urn:uuid:3328fc41-f1d… |
| r121_f_multicodec_prefix_unchecked | B | BI-BAT | FAIL M3 sai tiền tố multicodec ⇒ null |
| r121_g_build_ignores_prev_id | B | BI-BAT | FAIL B2 cập nhật từ bản cũ: giữ key id, authentication, assertionMethod |
| r121_h_build_no_vnu_context | B | BI-BAT | FAIL B2 thêm @context vnu và vnu:profile đúng nội dung |
| r121_i_name_prefers_prev_profile | B | BI-BAT | FAIL D1 tên ưu tiên chứng thư phê duyệt > profile cũ > nhãn; mã theo chứng thư |
| r121_j_role_never_admin | B | BI-BAT | FAIL D3 (A6) bản ghi admin: get_delegator (nếu có) KHÔNG làm grantedByRole thành issuer — chỉ xét khi role=issuer ; FAIL D4 role: admin còn sống ⇒ ad… |
| r121_k_root_not_detected | B | BI-BAT | FAIL D3 grantedByRole: người cấp là root ⇒ root; có người uỷ quyền ⇒ issuer; còn lại ⇒ admin |
| a6_delegator_read_for_admin | B | BI-BAT | FAIL D3 (A6) bản ghi admin: get_delegator (nếu có) KHÔNG làm grantedByRole thành issuer — chỉ xét khi role=issuer |
| a9_build_drops_extra_keys | B | BI-BAT | FAIL B3 (A9) giữ đủ 3 khoá theo thứ tự, id không đổi -> did:vnu:0x1111111111111111111111111111111111111111111111111111111111111111#key-1 |
| a9b_build_extra_ed_not_converted | B | BI-BAT | FAIL B3 (A9) khoá Ed25519 phụ đổi sang Multikey cùng khoá, bỏ publicKeyHex |
| a9c_build_unreadable_key_altered | B | BI-BAT | FAIL B3 (A9) khoá không đọc được (Ed448 JWK) giữ nguyên từng trường |
| gd_a_no_status_guard | B | BI-BAT | FAIL KR3 DID không hoạt động hoặc tài liệu lệch bản neo vẫn chặn ; FAIL G1 DID bị thu hồi/tạm ngưng ⇒ 'DID không còn hoạt động…' |
| gd_b_no_integrity_guard | B | BI-BAT | FAIL KR3 DID không hoạt động hoặc tài liệu lệch bản neo vẫn chặn ; FAIL G2 tài liệu không khớp bản neo (integrityOk=false) ⇒ 'không khớp bản neo' |
| gd_c_array_doc_accepted | B | BI-BAT | FAIL G3 tài liệu hiện hành mảng ⇒ 'Chưa tải được tài liệu DID hiện hành; thử lại sau.' (khác thông điệp khoá lệch) |
| gd_d_no_wallet_key_check | B | BI-BAT | FAIL KR1 chưa biết khoá ví có hiện hành không ⇒ không ký đè khoá trong tài liệu ; FAIL G4 khoá trong tài liệu ≠ khoá ví ⇒ 'Khoá … khác khoá của ví nà… |
| gd_e_no_roleversion_check | B | BI-BAT | FAIL G5 roleVersion chuỗi ≠ bản cơ sở ⇒ từ chối |
| gd_f_no_approvedat_check | B | BI-BAT | FAIL G5 approvedAt chuỗi ≠ grantedAt cơ sở ⇒ từ chối |
| gd_g_no_approvedby_check | A | BI-BAT | FAIL G5 approvedBy chuỗi ≠ grantedBy cơ sở ⇒ từ chối; viết hoa/ngắn cùng địa chỉ thì không |
| gd_h_first_key_only_dropped | B | BI-BAT | FAIL G4 chỉ xét khoá ĐẦU (vm[0]): khoá ví nằm ở vị trí 2 ⇒ từ chối |
| t1_groupof_no_null_priority | B | BI-BAT | LOI 2b-c chuoi null: authentic=null, contentNote 'unknownIssuer', the 'unknown', nhom Don vi cap 'chua kiem duoc' (null) -> [{"urn:uuid:3988731f-08d2… |
| a3_verifymany_no_onerror | B | BI-BAT | LOI E mục ném lỗi báo qua onError đúng 1 lần (id mục giữa, Error 'boom'); không có kết quả onResult cho mục đó -> [] |
| a3b_verifymany_receiver_error_propagates | B | BI-BAT | LOI E onResult ném lỗi: cả 3 mục vẫn được giao (3 lần), KHÔNG báo qua onError, verifyMany không reject -> seen=2 errs=0 rejected=receiver |
| a3c_verifymany_receiver_error_as_verify_error | B | BI-BAT | LOI E onResult ném lỗi: cả 3 mục vẫn được giao (3 lần), KHÔNG báo qua onError, verifyMany không reject -> seen=3 errs=3 rejected= |
| cn_a_naming_wrong_label | B | BI-BAT | LOI naming: bit 8 chi nhan loai, khong nhan du lieu bieu mau -> {"name":"Bằng cử nhân","description":"Bằng cử nhân. Người học chọn từng thuộc tính để… |
| cn_c_naming_description_wrong | B | BI-BAT | LOI naming: bit 1 chi nhan loai, khong nhan du lieu bieu mau -> {"name":"Bằng cử nhân","description":"Bằng cử nhân"} ; LOI naming: bit 8 chi nhan loa… |
| di_m_vc_form_label_follows_vp | B | BI-BAT | LOI DI to hop VC moi x VP cu: fact 'Dạng chữ ký' cua don vi cap = "W3C Data Integrity (eddsa-jcs-2022)" (moi VC) -> ["Chữ ký tách rời (bản cũ)","Chữ … |
| di_m2_vp_form_label_always_di | B | BI-BAT | LOI DI to hop VC moi x VP cu: fact 'Dạng chữ ký' cua nguoi giu = "Chữ ký tách rời (bản cũ)" (khong lay theo VC) -> ["W3C Data Integrity (eddsa-jcs-20… |
| di_n_no_type_check | B | BI-BAT | FAIL X1 type khác DataIntegrityProof -> Chữ ký không khớp nội dung |
| di_o_no_cryptosuite_check | B | BI-BAT | FAIL X2 cryptosuite khác eddsa-jcs-2022 -> Chữ ký không khớp nội dung |
| di_p_no_multibase_prefix_check | A | BI-BAT | FAIL X6 proofValue không bắt đầu 'z' -> Chữ ký không khớp nội dung ; FAIL X6 proofValue tiền tố multibase khác 'z' (thay 'z' bằng 'u', thân base58 vẫ… |
| di_q_no_sig_length_check | B | BI-BAT | FAIL X6 proofValue sai độ dài (cắt 2 ký tự) -> signature of length 64 expected, got 63 |
| di_s_proof_context_wins | B | BI-BAT | FAIL X10 (A2) proof mang '@context' riêng KHÔNG đổi phần băm: chữ ký ký theo @context của tài liệu vẫn đạt -> Chữ ký không khớp nội dung |
| di_s2_context_from_proof_only | B | BI-BAT | FAIL X10 (A2) proof mang '@context' riêng KHÔNG đổi phần băm: chữ ký ký theo @context của tài liệu vẫn đạt -> Chữ ký không khớp nội dung ; FAIL D4 VP… |
| a11_audit_key_typo | C | BI-BAT | FAIL 8a. khoa AUDIT_ACTION khong co o Go: did.updat (Go co 28 hanh dong) ; FAIL 8a. moi khoa AUDIT_ACTION (17) la hanh dong Go co that (Go: 28 hanh d… |
| a11b_audit_label_wrong | B | BI-BAT | FAIL 8b. 'did.update': Go ghi, nhan 'Cập nhật hồ sơ DID', nhom did -> {"label":"Cập nhật DID","tone":"info","group":"did"} |
| g1_merge_null_beats_false | B | BI-BAT | LOI 126 ba trang thai: chi so VC khac bang chung (loi cuc bo) + get_root_indices null => false -> {"group":"validity","name":"Chỉ số trạng thái hợp l… |
| sd_a_label_dropped | B | BI-BAT | FAIL băm: chu thuong -> 0x1dece7b35720e379e8150cb3275bcc58781d77e6983edc2f7e96c0ca53317cb4 ; FAIL băm: tieng Viet dung san (NFC) -> 0x92216be62485c5d… |
| sd_b_digests_not_sorted | C | BI-BAT | FAIL loại 1: đủ mục, kiểm đạt, không ẩn mục nào ; FAIL loại 1: digests là bản xếp tăng dần của băm các mục |
| sd_c_one_salt_for_all | B | BI-BAT | FAIL loại 1: mỗi mục một muối 16 byte ; FAIL loại 8: mỗi mục một muối 16 byte |
| sd_w_lone_surrogate_ok | B | BI-BAT | FAIL dựng: surrogate lẻ (nửa đầu ở cuối) thì từ chối, nói rõ lý do ; FAIL dựng: surrogate lẻ (nửa sau ở đầu) thì từ chối, nói rõ lý do |
| sd_x_nested_keys_unchecked | B | BI-BAT | FAIL dựng: surrogate lẻ (ở khoá lồng nhau) thì từ chối, nói rõ lý do |
| sd_d_no_digest_match | A | BI-BAT | FAIL kiểm: sua gia tri -> {"selective":true,"disclosed":2,"hidden":3,"problem":null} ; FAIL kiểm: sua ten -> {"selective":true,"disclosed":1,"hidden"… |
| sd_e_no_duplicate_name | B | BI-BAT | FAIL kiểm: trung ten: cung mot muc hai lan -> {"selective":true,"disclosed":2,"hidden":3,"problem":null} ; FAIL kiểm: trung ten: hai muc deu duoc ky … |
| sd_f_no_override_check | B | BI-BAT | FAIL kiểm: de thuoc tinh san co, muc duoc ky -> {"selective":true,"disclosed":1,"hidden":0,"problem":null} |
| sd_g_any_name | B | BI-BAT | FAIL kiểm: ten bi cam, muc duoc ky: 'id' -> {"selective":true,"disclosed":0,"hidden":0,"problem":"Có mục thuộc tính đè lên thuộc tính sẵn có của văn … |
| sd_h_no_order_check | B | BI-BAT | FAIL kiểm: bam khong sap xep -> {"selective":true,"disclosed":5,"hidden":0,"problem":null} ; FAIL kiểm: bam trung nhau -> {"selective":true,"disclose… |
| sd_i_no_digest_limit | B | BI-BAT | FAIL kiểm: 65 thuoc tinh: qua nhieu -> {"selective":true,"disclosed":0,"hidden":65,"problem":null} |
| sd_j_no_item_limit | B | BI-BAT | FAIL kiểm: nhieu muc hon so bam -> {"selective":true,"disclosed":0,"hidden":0,"problem":"Có mục thuộc tính không khớp băm đơn vị cấp đã ký."} ; FAIL … |
| sd_k_legacy_with_items_ok | B | BI-BAT | FAIL kiểm: van bang cu bi gan them muc -> {"selective":false,"disclosed":0,"hidden":0,"problem":null} ; FAIL kiểm: van bang cu bi gan danh sach rong … |
| sd_l_select_sends_all | C | BI-BAT | FAIL bản chọn một thuộc tính: một dòng, 4 thuộc tính không được tiết lộ, không có học phần -> {"rows":[{"key":"vnu:fullName","label":"Họ và tên","val… |
| sd_m_hidden_count_zero | B | BI-BAT | FAIL kiểm: lo hai muc, dao thu tu -> {"selective":true,"disclosed":2,"hidden":0,"problem":null} ; FAIL kiểm: danh sach muc rong -> {"selective":true,… |
| sd_n_content_keeps_items | B | BI-BAT | FAIL băm nội dung không đổi khi bỏ bớt mục ; FAIL loại 1: contentHash và chữ ký phủ bản không có mục thuộc tính |
| sd_o_verify_check_advisory | B | BI-BAT | FAIL loại 1, lộ 0/8: xác minh đạt, nêu đúng số không tiết lộ -> [] ; FAIL loại 1, lộ 1/8: xác minh đạt, nêu đúng số không tiết lộ -> [] |
| sd_p_verify_skips_legacy_items | A | BI-BAT | FAIL gắn mục thuộc tính vào văn bằng cũ: không đạt |
| sd_q_issuer_sig_over_items | B | BI-BAT | FAIL loại 1, lộ 0/8: xác minh đạt, nêu đúng số không tiết lộ -> [{"group":"issuer","name":"Chữ ký của đơn vị cấp","passed":false,"detail":"Chữ ký đơn… |
| sd_r_vault_accepts_missing | B | BI-BAT | FAIL thiếu mục: báo đúng số thuộc tính thiếu, không cất -> [[],""] |
| sd_s_vault_accepts_forged | B | BI-BAT | FAIL mục bị sửa: báo lỗi, không cất -> [] |
| sd_t_sign_over_items | B | BI-BAT | FAIL loại 1: contentHash và chữ ký phủ bản không có mục thuộc tính ; FAIL loại 8: contentHash và chữ ký phủ bản không có mục thuộc tính |
| sd_u_name_leaks_fullname | B | BI-BAT | FAIL loại 1: phần đơn vị cấp ký (gồm name, description) không chứa giá trị hay muối nào -> ["Hoàng Thị Ánh Tuyết"] ; FAIL loại 8: phần đơn vị cấp ký … |
| sd_v_subject_view_no_hidden | B | BI-BAT | FAIL bản chọn một thuộc tính: một dòng, 4 thuộc tính không được tiết lộ, không có học phần -> {"rows":[{"key":"vnu:gpa","label":"Điểm trung bình (GPA… |
| rm_a_invalid_counts | B | BI-BAT | FAIL thuộc tính tự khai không có trong văn bằng: không tính là đã đưa, văn bằng bị loại -> {"state":false,"types":[{"bit":1,"state":"received"}],"fie… |
| rm_b_unknown_counts | A | BI-BAT | FAIL chỉ dải bit của đơn vị cấp không đọc được (người trình bày đã kiểm xong): văn bằng chưa kiểm được, không phải đã nhận -> {"state":null,"types":[… |
| rm_c_presenter_ignored | B | BI-BAT | FAIL DID người trình bày bị khoá: không văn bằng nào được tính -> {"state":false,"types":[{"bit":1,"state":"received"}],"fields":[{"name":"vnu:fullNa… |
| rm_d_off_type_ignored | B | BI-BAT | FAIL sai loại: thiếu loại đã hỏi và có văn bằng ngoài loại, không xanh dù văn bằng thật -> {"state":false,"types":[{"bit":1,"state":"missing"}],"fiel… |
| rm_e_off_type_gives_fields | B | BI-BAT | FAIL thuộc tính chỉ có ở văn bằng sai loại: không tính là đã đưa -> [{"name":"vnu:fullName","state":"given"}] |
| rm_f_missing_type_ignored | B | BI-BAT | FAIL thiếu một trong hai loại: nêu đúng loại thiếu, không xanh, văn bằng vẫn thật -> {"state":false,"types":[{"bit":1,"state":"received"},{"bit":8,"s… |
| rm_g_withheld_ignored | B | BI-BAT | FAIL người học giấu xếp loại; văn bằng này không có GPA: hai lý do khác nhau, kết luận thật không đổi -> {"state":false,"types":[{"bit":1,"state":"re… |
| rm_h_absent_ignored | B | BI-BAT | FAIL người học giấu xếp loại; văn bằng này không có GPA: hai lý do khác nhau, kết luận thật không đổi -> {"state":false,"types":[{"bit":1,"state":"re… |
| rm_i_invalid_not_reported | B | BI-BAT | FAIL đúng loại nhưng đã thu hồi: không tính là đã nhận, không xanh -> {"state":false,"types":[{"bit":1,"state":"missing"}],"fields":[{"name":"vnu:ful… |
| rm_k_absent_as_withheld | C | BI-BAT | FAIL … thuộc tính của loại thiếu: văn bằng đã nhận không có (không nói người học giấu) -> [{"name":"vnu:fullName","state":"given"},{"name":"vnu:class… |
| rm_p_unsure_as_withheld | B | BI-BAT | FAIL thuộc tính đã đưa nhưng đơn vị cấp để trống (không ghi): không rõ do ai, KHÔNG nói người học không đưa -> {"state":false,"types":[{"bit":1,"stat… |
| rm_q_unclear_ignored | B | BI-BAT | FAIL đơn vị cấp không ghi học phần, người học giấu họ tên: không quy lỗi cho người học, cũng không khẳng định văn bằng không có -> {"state":true,"typ… |
| rm_u_no_content_without_vc | B | BI-BAT | FAIL không có văn bằng nào: không xanh -> {"state":false,"types":[],"fields":[],"conditions":[],"noContent":true,"problems":["Người trình bày hoặc bả… |
| rm_t_no_content_any | C | BI-BAT | FAIL … một bản giấu hết, một bản có nội dung: không nói vậy |
| rm_n_pending_not_unknown | B | BI-BAT | FAIL … người học giấu thuộc tính, chuỗi không trả lời: chưa kiểm được, không nói văn bằng không có -> {"state":false,"types":[{"bit":1,"state":"unkno… |
| rm_l_default_selects_all | B | BI-BAT | FAIL mặc định chỉ lộ phần được hỏi: trả lời sau mã hoá và giải mã không chứa thuộc tính còn lại ; FAIL yêu cầu không nêu thuộc tính: mặc định không l… |
| rm_m_gap_types_ignored | B | BI-BAT | FAIL phía người học: không còn thiếu gì |
| s1_no_salt | B | BI-BAT | FAIL văn bằng có trường muối -> undefined ; FAIL muối 16 byte, base64url 22 ký tự |
| s2_salt_weak_rng | B | BI-BAT | FAIL newSalt gọi crypto.getRandomValues đúng 1 lần mỗi muối, với Uint8Array 16 byte -> [] |
| s3_salt_short | B | BI-BAT | FAIL newSalt cho đúng 16 byte |
| s4_salt_cached | C | BI-BAT | FAIL cùng biểu mẫu, hai lần cấp cho hai muối khác nhau ; FAIL 2.000 muối liên tiếp không trùng -> 1 |
| s5_salt_after_sign | B | BI-BAT | FAIL văn bằng có trường muối -> undefined ; FAIL muối 16 byte, base64url 22 ký tự |
| g2_merge_code_swapped | B | BI-BAT | LOI statusOf 7 het han => expired / "Đã hết hạn" -> {"state":"not-yet-valid","label":"Chưa tới ngày hiệu lực","reason":"Văn bằng đã hết hạn (hoặc ngà… |
| w1_di_no_domain_in_head | B | BI-BAT | FAIL D1 VP có domain+challenge: proof mang đúng hai giá trị -> {"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-06T01:0… |
| w2_di_no_challenge_in_head | B | BI-BAT | FAIL D1 VP có domain+challenge: proof mang đúng hai giá trị -> {"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-06T01:0… |
| w3_audience_not_advisory | B | BI-BAT | LOI aud: domain ≠ DID bên xác minh ⇒ passed=false, code audience-mismatch, advisory -> [{"group":"validity","name":"Bản trình bày dành cho bên xác mi… |
| w4_challenge_not_advisory | B | BI-BAT | LOI aud: challenge có trong Map ⇒ passed=false, code challenge-reused, advisory -> [{"group":"validity","name":"Mã dùng một lần chưa được dùng","pass… |
| w5_audience_case_sensitive | B | BI-BAT | LOI aud: so DID khác hoa/thường (hex chữ hoa) vẫn đạt -> [{"group":"validity","name":"Bản trình bày dành cho bên xác minh này","passed":false,"detail… |
| w6_seen_always_empty | B | BI-BAT | LOI aud: challenge có trong Map ⇒ passed=false, code challenge-reused, advisory -> [{"group":"validity","name":"Mã dùng một lần chưa được dùng","pass… |
| w7_audience_no_did_prefix | B | BI-BAT | LOI aud: domain không bắt đầu 'did:' ⇒ không có phép audience |
| w8_di_domain_no_max_len | B | BI-BAT | FAIL D5 domain 129 ký tự ⇒ ném 'domain phải dài 1-128' |
| w9_di_challenge_len_loose | B | BI-BAT | FAIL D6 challenge 21 ký tự ⇒ ném 'challenge phải đúng 22 ký tự base64url' ; FAIL D6 challenge 23 ký tự ⇒ ném 'challenge phải đúng 22 ký tự base64url' |
| w10_seen_set_throws | C | BI-BAT | LOI seen: localStorage ném lỗi ⇒ markSeen/seenOf không ném, seenOf rỗng |
| w11_seen_limit_501 | B | BI-BAT | LOI seen: giới hạn 500 mục, giữ mới nhất, bỏ cũ nhất -> 501 ; LOI seen: gặp lại mục cũ nhất thì nó thành mới nhất (không bị đẩy ra trước mục khác) |
| x1_inbox_lookback_zero | B | BI-BAT | FAIL (m1) DID tạo 2026-12-05 ⇒ mốc tháng 2026-11 ⇒ after=300 (không phải 400 của tháng 12, không phải 0) → after=400 ; FAIL (m1) chỉ nhận phong bì se… |
| x2_inbox_error_skips_all | B | BI-BAT | FAIL (a) ket qua: received=1, failed=0 → {"received":0,"failed":[]} ; FAIL (a) mo dung 1 muc, la tag cua muc khop (khong goi mang cho muc khong khop) |
| x3_inbox_marks_no_month_filter | C | BI-BAT | FAIL (m1) DID tạo 2026-12-05 ⇒ mốc tháng 2026-11 ⇒ after=300 (không phải 400 của tháng 12, không phải 0) → after=400 ; FAIL (m1) chỉ nhận phong bì se… |
| x4_inbox_marks_even_with_cursor | B | BI-BAT | FAIL (b) lan sync sau gui after=12 → /inbox/scan?after=0&limit=200 ; FAIL (b) chi tai muc moi D; ack keep == false |
| x5_inbox_cursor_overwritten_by_mark | B | BI-BAT | FAIL (c2) mục đầu (seq 400 > mốc 300) lỗi lưu ⇒ con trỏ KHÔNG ghi (không nhảy lên mốc 300 hay 401) → failed=2 cur=300 |
| x6_inbox_no_created_at_null_guard | B | BI-BAT | FAIL (e) created_at=0 không hợp lệ ⇒ after=0, không gọi marks ; FAIL (e) created_at=-3 không hợp lệ ⇒ after=0, không gọi marks |
| y1_approval_vc_no_proof_check | A | BI-BAT | FAIL AV3 sửa name rồi tính lại băm (kẻ gian đồng bộ băm) ⇒ chữ ký trượt, nêu 'Chữ ký không khớp' -> null ; FAIL AV4 ký bằng khoá khác (issuer = admin… |
| y3_approval_vc_no_hash_check | B | BI-BAT | FAIL AV2 sửa name (băm trên chuỗi là của bản gốc) ⇒ lỗi băm -> Chữ ký chứng thư phê duyệt không hợp lệ (Chữ ký không khớp nội dung). ; FAIL AV2 thêm … |
| y5_verify_null_key_is_pass | B | BI-BAT | LOI vc-moi: views khong co getDidKey => passed=null, advisory, nhom issuer -> {"p":true,"d":"Không lấy được khoá của người phê duyệt để kiểm chữ ký c… |
| y6_verify_no_getDidKey_not_null | B | BI-BAT | LOI vc-moi: views khong co getDidKey => passed=null, advisory, nhom issuer -> {"p":false,"d":"Chưa có khoá công khai của người phê duyệt để kiểm chữ … |
| y7_verify_time_only_approvedAt | B | BI-BAT | LOI vc-moi: fact 'Thoi diem phe duyet' lay tu validFrom (khong co approvedAt) -> undefined |
| y8_approval_name_ignores_subject | B | BI-BAT | LOI vc-moi: hop le (khoa dung) => passed=true, advisory, nhom issuer -> {"p":true,"d":"Chứng thư phê duyệt khớp bản băm trên chuỗi: ."} ; LOI vc-moi:… |
| y9_approval_vc_issuer_not_checked | B | BI-BAT | FAIL AV5 evil ký đúng chữ ký bằng khoá evil nhưng chuỗi ghi approvedBy=admin ⇒ 'Người ký chứng thư khác người phê duyệt' ; FAIL AV5 evil ký + chuỗi g… |
| y10_approval_vc_subject_addr_not_checked | B | BI-BAT | FAIL AV8 credentialSubject.address sai ⇒ 'không dành cho đơn vị cấp này' ; FAIL AV8 chỉ credentialSubject.id đúng (address sai) vẫn lỗi |
| y11_approval_vc_no_key_required | B | BI-BAT | FAIL AV6 (#key-1) thiếu khoá (undefined) ⇒ lỗi 'Chưa có khoá công khai…' (không đạt) -> NÉM LỖI: Cannot read properties of undefined (reading 'replac… |
| z1_di_didkey_no_key_compare | B | BI-BAT | FAIL K4 khoá kiểm khác khoá trong did:key ⇒ từ chối, nêu 'did:key không khớp khoá kiểm' -> Chữ ký không khớp nội dung |
| z3_didkey_wrong_multicodec_ok | B | BI-BAT | FAIL AV18 did:key sai multicodec (0xec01 thay 0xed01) ⇒ 'Khoá trong chứng thư không hợp lệ.' -> Chữ ký chứng thư phê duyệt không hợp lệ (Chữ ký không… |
| z4_verify_getDidKey_for_didkey | B | BI-BAT | LOI did:key: hop le => getDidKey KHONG duoc goi (0 lan), ten/ma ghi vao issuerNameByAddress -> 0xc05c36e10dd4d333c0a996045a28e1b570d6b2a388479d9dbe55… |
| z5_approval_no_approverKey_compare | A | BI-BAT | FAIL AV17 did:key: khoá truyền vào KHÁC khoá trong proof ⇒ 'Khoá trong chứng thư khác khoá của người phê duyệt.' -> null ; FAIL AV17 did:key: khoá tr… |
| z6_createproof_ignores_vmdidkey | B | BI-BAT | FAIL K3 createProof vmDidKey: verificationMethod = did:key:z6Mk…#z6Mk… (mb tính tay từ khoá ví) -> did:vnu:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa… |
| z7_approval_vc_not_didkey | B | BI-BAT | FAIL AV16 buildApprovalVc ký verificationMethod = did:key:<mb>#<mb> với mb tính độc lập từ khoá ví -> did:vnu:0xfac053b8cfa1687b59ef4c2d1d4387ea82457… |
| z8_didkey_ab_accepted | B | BI-BAT | FAIL K2 keyFromDidKey từ chối: sai multicodec, 31 byte, A≠B, thiếu #, không base58, thiếu 'z', không phải did:key ; FAIL K4 did:key:A#B ⇒ từ chối |
| aa12_held_null_is_ok | B | BI-BAT | LOI scope [goi gon null]: ba phep lo (neo, thu hoi, tam ngung) x 3 VC deu passed=null va scope batch |
| aa15_status_no_root_held_branch | B | BI-BAT | LOI C2 lô bị tạm giữ ⇒ mọi văn bằng 'suspended' nhãn 'Lô đang tạm ngưng'; phép 'Gốc Merkle không bị tạm ngưng' false, code root-held -> [{"state":"in… |
| aa16_status_no_window_label | B | BI-BAT | LOI D1 neo trong cửa sổ bất tín nhiệm ⇒ phép CHÍNH false, code issuer-untrusted-window, trạng thái 'unauthorized', nhãn 'Đơn vị cấp không được tin cậ… |
| bb7_abort_msg_3030_missing | B | BI-BAT | FAIL 9. root_hold ma 3030 dich dung -> nhan: "Giao dịch bị chuỗi từ chối (root_hold, mã lỗi 3030)" ; FAIL 10. mọi mã errors.move đều có câu dịch (khô… |
| bb8_abort_msg_1035_wrong | B | BI-BAT | FAIL 9. trust_window ma 1035 dich dung -> nhan: "Đơn vị kế nhiệm không hợp lệ (mã lỗi 1035)" |
| bb9_reasonLabel_no_fallback | B | BI-BAT | LOI reasonLabel: ma ngoai bang (9, 255) -> 'Mã 9', 'Mã 255' (khong rong) -> / |
| bb10_reason4_label_changed | B | BI-BAT | LOI reasonLabel: bang 9 ma 0..8 dung nhan hien thi (bb10: doi nhan 4 thanh khong dau phai do) -> Khác/Lộ khoá/Sai dữ liệu/Chủ văn bằng yêu cầu/Gian l… |
| bb11_bcs_u8_no_range | B | BI-BAT | FAIL u8: 256 bị từ chối với thông điệp "ngoài khoảng" → không ném ; FAIL u8: -1 bị từ chối với thông điệp "ngoài khoảng" → không ném |
| bb12_bcs_u8_no_upper | B | BI-BAT | FAIL u8: 256 bị từ chối với thông điệp "ngoài khoảng" → không ném ; FAIL u8: 1000 bị từ chối với thông điệp "ngoài khoảng" → không ném |
| bb13_bcs_u8_no_lower | B | BI-BAT | FAIL u8: -1 bị từ chối với thông điệp "ngoài khoảng" → không ném |
| bb14_bcs_u8_no_integer | B | BI-BAT | FAIL u8: 1.5 bị từ chối với thông điệp "ngoài khoảng" → không ném ; FAIL u8: abc bị từ chối với thông điệp "ngoài khoảng" → không ném |
| bb15_params_coded_wrong_kind | B | BI-BAT | FAIL authority::revoke_admin khớp mã Move → address,u8 vs bảng address,u64 ; FAIL u8: byte đứng trước là độ dài 0x01 (tham số 1 byte bọc uleb) |
| bb16_params_add_window_missing_arg | B | BI-BAT | FAIL trust_window::add_window khớp mã Move → address,u64,u64,u8 vs bảng address,u64,u8 |
| bb17_params_suspend_root_dropped | B | BI-BAT | FAIL mọi entry của hợp đồng v3 (34) có trong ENTRY_PARAMS → root_hold::suspend_root |
| ee8_statusof_held_before_revoked | B | BI-BAT | LOI C2 văn bằng thu hồi trong lô bị giữ ⇒ 'revoked' (thu hồi ưu tiên), văn bằng kia 'suspended' |
| v143_a_recover_404_is_failed | B | BI-BAT | FAIL missing = 1 (k1: may chu 404) -> [] ; FAIL missing liet ke dung ma cua k1 |
| v143_b_recover_no_skip_held | B | BI-BAT | FAIL restored = 1 (chi k0) -> {"restored":["urn:uuid:6c65719f-f541-4e74-b854-c9782447d9ca","urn:uuid:866aa931-ae83-4e3d-98fd-1e44e59094a0"],"missing"… |
| v144_a_no_mask_filter | B | BI-BAT | LOI IS2 mat na 16: chi Chung chi ngan han -> 1,2,4,8,16 ; LOI IS3 mat na 24: Bang diem + Chung chi -> 1,2,4,8,16 |
| v144_b_empty_list | B | BI-BAT | LOI mat na chi co bit uy quyen / ban ghi quan tri (0): hien du, khong bao gio rong |
| v144_c_year_prefilled | B | BI-BAT | LOI form trong: nam KHONG dien san -> 2026 |
| v144_d_no_year_check | B | BI-BAT | LOI nam '20262026' (go de): tu choi -> null ; LOI nam '26': tu choi |
| v144_e_retry_forever | B | BI-BAT | LOI het 3 lan thu lai -> dung |
| sl1_status_no_gzip | B | BI-BAT | FAIL V2 cùng dải bit sau giải nén ; FAIL K1 bên ngoài kiểm chữ ký và đọc đúng bit ở biên, ở giữa |
| sl2_status_any_length | B | BI-BAT | FAIL K4 dải bit sai độ dài bị từ chối trước khi ký |
| sl3_status_stale_no_reminder | B | BI-BAT | FAIL L3 lỗi thời: nhắc ký lại |
| sl4_status_validity_30d | B | BI-BAT | FAIL V2 thư viện giao diện dựng đúng phần thân như véc-tơ ; FAIL X5 sau 14 ngày ⇒ ngoài thời hạn, trước đó một giây thì còn hạn |
| sl5_status_soon_never | B | BI-BAT | FAIL L5 còn đúng 3 ngày: sắp hết hạn; còn hơn 3 ngày: chưa nhắc |
| vpr_a_no_domain | B | BI-BAT | LOI F3 sai aud (ky cho ben khac, cung nonce) => phep KHONG dat dung ly do, ket luan khong hop le -> true "Người trình bày đã ký đúng DID của bạn và m… |
| vpr_b_no_nonce | B | BI-BAT | LOI F3 sai nonce (phat lai ban trinh bay cu) => phep KHONG dat dung ly do, ket luan khong hop le -> true "Người trình bày đã ký đúng DID của bạn và m… |
| vpr_c_no_expiry | B | BI-BAT | LOI F3 het han => phep KHONG dat dung ly do, ket luan khong hop le -> true "Người trình bày đã ký đúng DID của bạn và mã một lần trong yêu cầu còn hạ… |
| vpr_d_no_holder_sig | A | BI-BAT | LOI F3 sua challenge trong proof sau khi ky => phep KHONG dat dung ly do, ket luan khong hop le -> true "Người trình bày đã ký đúng DID của bạn và mã… |
| vpr_e_request_sig_ignored | B | BI-BAT | LOI A7 vi bi khoa khi dang cho may chu => bao ro, khong tra ra yeu cau ; LOI B1 sua id => chu ky khong dung -> null |
| vpr_f_owner_ignored | B | BI-BAT | LOI B2 doi aud sang DID nguoi khac (giu khoa cu) => khong phai chu DID ; LOI B2 ke gian ky lai bang khoa minh nhung mao aud cua V => khong phai chu D… |
| vpr_g_request_expiry_ignored | B | BI-BAT | LOI B4 con 1 giay: dung duoc; dung giay het han: het han |
| vpr_h_no_domain_label | B | BI-BAT | LOI A2 chu ky phu nhan mien v2 + ban tuan tu hoa tat dinh (kiem doc lap bang ed25519) ; LOI A2 chu ky KHONG dung cho ban khong nhan |
| vpr_i_answer_not_bound | B | BI-BAT | LOI D3 cung khoa tam nhung yeu cau khac o id => khong mo duoc ; LOI D3 cung khoa tam nhung yeu cau khac o nonce => khong mo duoc |
| vpr_j_pending_not_purged | B | BI-BAT | LOI E2 qua an han => null va XOA yeu cau cua MOI vi khoi thiet bi; khong dung khoa khac -> khac,vnu-vp-request:0x1c1441cdbd6d9fc8dd9c5592a114d766aabb… |
| vpr_k_bidi_note | B | BI-BAT | LOI A6 loi nhan co ky tu doi chieu chu => khong tao ; LOI A6 loi nhan co xuong dong => khong tao |
| vpr_l_open_return | B | BI-BAT | LOI C4 duong quay lai sau khi mo vi: chi nhan trang tra loi yeu cau |
| vpr_m_check_advisory | B | BI-BAT | LOI F1 tra loi dung yeu cau => phep dat, KHONG phai tham khao, ket luan dat -> [] ; LOI F3 sai nonce (phat lai ban trinh bay cu) => phep KHONG dat du… |
| vpr_n_legacy_sig_counts | B | BI-BAT | LOI F3 chu ky tach roi kieu cu (domain/challenge tu khai, khong duoc ky phu) => phep KHONG dat dung ly do, ket luan khong hop le -> true "Người trình… |
| vpr_o_answer_without_check | B | BI-BAT | LOI G2 yeu cau bi sua => khong ky ; LOI G2 chu ky sai VA het han => van khong ky |
| vpr_r_grace_always | A | BI-BAT | LOI F3 het han => phep KHONG dat dung ly do, ket luan khong hop le -> true "Người trình bày đã ký đúng DID của bạn và mã một lần trong yêu cầu còn hạ… |
| vpr_s_late_answer_overwrites | B | BI-BAT | LOI E6 da tao yeu cau khac: tra loi den tre khong de len |
| vpr_y_answer_dies_with_request | B | BI-BAT | LOI E8 tra loi da cat: qua an han cua yeu cau van giu toi 1 gio sau luc nhan ; LOI E8 moc nhan hong => null va xoa, khong giu mai |
| vpr_z_answer_kept_forever | B | BI-BAT | LOI E8 moc nhan hong => null va xoa, khong giu mai |
| vpr_t_note_type | C | BI-BAT | LOI B6 note la doi tuong {length:5} => tu choi -> duoc nhan ; LOI B6 note la mang => tu choi -> duoc nhan |
| vpr_u_no_skew | B | BI-BAT | LOI A5 do lech dong ho: thoi gian con lai = dung thoi han, khong phai 111 giay -> 0 |
| vpr_v_keys_without_wallet | B | BI-BAT | LOI D2 cung seed nhung vi khac => khoa khac, khong mo duoc ; LOI D2 yeu cau dang cho: dung vi => dung khoa; khoa vi da doi (cung dia chi) => null, kh… |
| vpr_w_locked_mid_create | B | BI-BAT | LOI A7 vi bi khoa khi dang cho may chu => bao ro, khong tra ra yeu cau |
| vpr_x_rotated_key_unseen | B | BI-BAT | LOI D2 yeu cau dang cho: dung vi => dung khoa; khoa vi da doi (cung dia chi) => null, khong phai khoa sai |
| clk_a_wait_wall_clock | B | BI-BAT | FAIL D1 waitForTx, dong ho lui 1 gio: reject trong han (<= 1500 ms) -> khong reject trong 3000 ms (treo) ; FAIL D2 waitForTx, dong ho tien 1 gio: van… |
| clk_b_breaker_wall_clock | B | BI-BAT | LOI 429(d3): 429 den sau 2,3 s, dong ho lui 1,3 s => van coi la nut treo, 1 loi goi -> ket qua=null; rootCalls=2 ; LOI 429(d3): 429 nhanh, dong ho ti… |
| kn_a_second_hop | B | BI-BAT | LOI ke nhiem: the cua ca 3 van bang neu don vi ke nhiem TRUC TIEP (buoc 1), khong lay buoc 2 -> [{"address":"0x22222222222222222222222222222222222222… |
| kn_b_name_of_issuer | C | BI-BAT | LOI ke nhiem: the cua ca 3 van bang neu don vi ke nhiem TRUC TIEP (buoc 1), khong lay buoc 2 -> [{"address":"0x11111111111111111111111111111111111111… |
| kn_c_hidden_when_unauthentic | B | BI-BAT | LOI ke nhiem: van bang KHONG dat (chu ky don vi sai) van khong dat, the van neu don vi ke nhiem -> [false,null] |
| kn_d_no_did | B | BI-BAT | LOI ke nhiem hien: 'Đơn vị này đã được thay bằng' + DID day du o title + noi ro chi la thong tin -> <p class="mt-1 text-sm">Đơn vị này đã được thay b… |
| kn_e_no_info_note | B | BI-BAT | LOI ke nhiem hien: 'Đơn vị này đã được thay bằng' + DID day du o title + noi ro chi la thong tin -> <p class="mt-1 text-sm">Đơn vị này đã được thay b… |
| kr_a_promote_before_chain | C | BI-BAT | FAIL C4 dong tab sau khi ghi dau, truoc khi gui: vi mo bang khoa cu, hai khoa con nguyen ; FAIL bo chay den het -> RotatedNotSignedInError: Đã đổi kh… |
| kr_b_no_sent_mark | B | BI-BAT | FAIL B6 dau 'sap gui' ghi TRUOC khi gui va dung bang han cua giao dich -> undefined / 1798039080 ; FAIL C4 dong tab sau khi ghi dau, truoc khi gui: v… |
| kr_c_no_settle_on_open | B | BI-BAT | FAIL C6 giao dich da vao khoi, dong tab truoc khi nhan tra loi: lan mo sau tu hoan tat ; FAIL C11b da gui ma mat mang: khong mo bua bang khoa co the … |
| kr_d_open_blindly_after_send | B | BI-BAT | FAIL C11b da gui ma mat mang: khong mo bua bang khoa co the da bi thay |
| kr_e_rotate_to_unconfirmed_words | B | BI-BAT | FAIL D4 the kia da lam lai bang 12 tu khac: khong doi sang khoa ma nguoi dung chua chep -> Không có lần đổi khoá nào đang dở sang khoá này |
| kr_f_cancel_while_valid | B | BI-BAT | FAIL E1 da gui, con han: khong cho huy ; FAIL E2 vua qua han giao dich: chua cho huy (chua het khoang du) |
| kr_g_cancel_without_chain | B | BI-BAT | FAIL E4 chuoi da ap khoa moi: khong huy duoc du da qua han |
| kr_h_no_lock_when_login_fails | B | BI-BAT | FAIL C14 doi xong nhung chua dang nhap lai duoc: noi ro, khoa phien cu -> Đã đổi khoá xong nhưng chưa đăng nhập lại được (dịch vụ tạm dừng). Hãy mở l… |
| kr_i_session_outlives_key | B | BI-BAT | FAIL C8b giao dich vao sau: phien dang mo het gia tri, khong duoc khoi phuc qua F5 |
| kr_j_old_key_dropped | B | BI-BAT | FAIL B5 khoa cu con, chi de giai ma ; FAIL B9 mo lai: khoa moi de ky, khoa cu trong danh sach giai ma |
| kr_k_discard_racy | B | BI-BAT | FAIL D5 huy khong xoa khoa ma the khac vua gui |
| kr_l_stage_overwrites | B | BI-BAT | FAIL D1 hai the cung sinh khoa: chi mot khoa moi, cung 12 tu ; FAIL D2 hai the cung gui: ca hai ket thuc tren cung khoa moi, khong mat khoa -> Khoá m… |
| kr_m_import_stale_key | B | BI-BAT | FAIL F7 nap tep sao luu cu de len vi da doi khoa: tu choi, vi tren may giu nguyen ; FAIL F8 khoi phuc bang 12 tu cu ma khong hoi duoc chuoi: khong gh… |
| kr_n_import_drops_pending | B | BI-BAT | FAIL F10 tep mang khoa do KHAC khoa do tren may: khong de mat khoa nao ; FAIL bo chay den het -> Error: Không có lần đổi khoá nào đang dở sang khoá n… |
| kr_o_restore_replaced_key | B | BI-BAT | FAIL F2 12 tu cu: noi ro da duoc thay ; FAIL F3 khoa rieng cu: cung cau tra loi |
| kr_p_restore_derived_address | B | BI-BAT | FAIL F1 12 tu moi dan ve dia chi cu, khong phai dia chi suy ra ; FAIL F2 12 tu cu: noi ro da duoc thay |
| kr_r_login_without_key | B | BI-BAT | FAIL bo chay den het -> RotatedNotSignedInError: Đã đổi khoá xong nhưng chưa đăng nhập lại được (Chữ ký không hợp lệ). Hãy mở lại ví ngay khi có mạng… |
| kr_s_expiry_not_pinned | B | BI-BAT | FAIL B6 dau 'sap gui' ghi TRUOC khi gui va dung bang han cua giao dich -> 1798039744 / 1798039774 |
| kr_t_session_stores_retired_plain | B | BI-BAT | FAIL (viii) meta khong mang khoa cu -> address,publicKeyHex,did,role,label,retiredKeys |
| kv_a_holder_old_key_ok | B | BI-BAT | FAIL C1 ban trinh bay ky bang khoa cu: khong dat, bao tao lai -> Chữ ký đúng và khoá khớp DID người trình bày. ; FAIL C1b bang chung dau bi co y lam … |
| kv_f_present_current_key_only | A | BI-BAT | FAIL B2 moi van bang kem dung khoa da ky no, hoi lich su khoa dung mot lan -> get_key_history ; FAIL B3 van bang truoc va sau khi doi cung hop le tro… |
| kv_g_history_error_hidden | B | BI-BAT | FAIL B9 khong doc duoc lich su khoa: bao loi, khong dung ban trinh bay sai khoa |
| kv_h_answer_false_when_silent | B | BI-BAT | FAIL C5 tra loi yeu cau luc chuoi im lang: chua kiem duoc, khong ket toi la tra loi sai -> Chữ ký người trình bày=null: Không đọc được chuỗi để kiểm … |
| kv_i_approver_history_error_ok | B | BI-BAT | FAIL E3 khong doc duoc lich su: chua kiem duoc, khong dat |
| kv_j_approver_always_asks | A | BI-BAT | FAIL A2 mot loi goi gop cho ca khoa don vi lan khoa nguoi trinh bay, khong hoi lich su khoa -> get_verify_bundle_multi,get_key_history ; FAIL B4 so l… |
| kv_k_seal_to_replaced_key | B | BI-BAT | FAIL G1 danh ba con khoa da bi thay: khong niem phong, khong lo cho khoa cu ; FAIL bo chay den het -> Error: Khoá công khai của người nhận không khớp… |
| kv_l_vault_no_reseal | B | BI-BAT | FAIL bo chay den het -> Error: Ví này không nằm trong danh sách người được đọc văn bằng |
| kv_m_vault_writes_old_key | B | BI-BAT | FAIL H4 chuyen xong: chi khoa moi cung doc va mo duoc, muc hong van con ; FAIL H5 chay lai khong ghi gi them |
| kv_n_rekey_resurrects | B | BI-BAT | FAIL H9 nguoi dung xoa dung luc dang chuyen: khong lam song lai |
| kv_o_reack_new_tag | B | BI-BAT | FAIL H12 bat giu ho sau khi doi khoa: dung the cua phong bi goc, may chu nhan -> {"acked":0,"gone":0,"failed":[{"vcId":"urn:uuid:30ff47c0-552e-451c-b… |
| kv_p_inbox_current_key_only | B | BI-BAT | FAIL H10 vi da doi khoa nhan du phong bi gui cho khoa cu, khong loi -> {"received":0,"failed":[]} ; FAIL bo chay den het -> TypeError: Cannot read pr… |
| kv_q_request_old_key_ok | B | BI-BAT | FAIL I2 yeu cau ky bang khoa cu: chan, noi ro khoa da bi thay |
| kv_r_request_unverified_ok | A | BI-BAT | FAIL I5 chuoi im lang, yeu cau ky bang khoa goc DA BI THAY: 'chua kiem duoc', khong cho gui -> null ; FAIL I5b chuoi im lang, ben hoi chua tung doi k… |
| kv_u_did_key_any_wallet | B | BI-BAT | FAIL KR1 chưa biết khoá ví có hiện hành không ⇒ không ký đè khoá trong tài liệu ; FAIL G4 khoá trong tài liệu ≠ khoá ví ⇒ 'Khoá … khác khoá của ví nà… |
| kv_v_request_dropped_silently | B | BI-BAT | FAIL B14 yeu cau dang cho bi huy kem loi nhac |
| kv_w_old_key_no_rescan | B | BI-BAT | FAIL H17 them 12 tu cu: quet lai tu dau, nhan duoc phong bi cu va cat cho khoa moi -> {"received":0,"failed":[]} |
| kv_x_export_hides_rekey_error | C | BI-BAT | FAIL H21 chuyen ket hong: khong xuat tep, noi ro ly do -> van xuat tep |
| kv_ab_did_key_asks_did | B | BI-BAT | FAIL E6 chung thu ky bang did:key: khong hoi tai lieu DID cua nguoi phe duyet (da doi khoa, hoac khong co DID), van ra ten -> khong ten,Don vi ho so,… |
| rcp_a_no_retry | B | BI-BAT | FAIL G8 nut ban (429) mot lan: thu lai, van kiem xong ca lo -> view verifier_view::get_recipients [{"problem":"Không kiểm được DID người nhận trên ch… |
| rcp_d_suspended_ok | B | BI-BAT | FAIL G11 vi chua dang ky DID: noi dung ly do ; FAIL G12 DID dang tam ngung: chan |
| rcp_e_did_not_compared | A | BI-BAT | FAIL G13 DID khai khac DID dang ky: chan |
| rcp_f_key_assumed | B | BI-BAT | FAIL G14 nguoi nhan da doi khoa: tra khoa hien hanh |
| kv_y_export_raw_envelopes | B | BI-BAT | FAIL H24 phong bi cu ve dung luc dang xuat: tep van mo duoc het -> 2/0/1 |
| kv_z_second_rotation_new_tag | B | BI-BAT | FAIL H25 doi khoa hai lan: chuyen ket giu the cua phong bi goc -> lan 1 true, lan 2 false ; FAIL H26 nhap tep cua khoa lan mot sau khi doi lan hai: t… |
| kr_u_session_drops_retired | B | BI-BAT | FAIL (viii) restore tra dung khoa dang dung va tung khoa cu |
| p3_council_no_pkg_check | B | BI-BAT | LOI C4 gói khác (địa chỉ module khác) ⇒ 'không thuộc gói hợp đồng của hệ thống này' -> {"ok":true,"short":"authority::grant_admin","fn":"0xe2e2e2e2e2… |
| p3_council_exec_unrecognized | B | BI-BAT | LOI D5 hàm không nhận diện được ⇒ canExecute luôn false, dù đủ phiếu và ở đầu hàng -> {"yes":2,"no":0,"missing":0,"myVote":null,"isHead":true,"readyF… |
| p3_council_no_self_vote | B | BI-BAT | LOI D1 2/3: đề xuất 1 phiếu thuận, thành viên khác xem ở đầu hàng ⇒ thiếu 1 phiếu thuận (chưa tính phiếu của người thực thi), nhưng người thực thi tự… |
| p3_council_not_head | B | BI-BAT | LOI D4 không ở đầu hàng ⇒ KHÔNG thực thi dù đủ phiếu (chuỗi chỉ thực thi đề xuất đầu hàng) -> {"yes":2,"no":0,"missing":0,"myVote":null,"isHead":fals… |
| p3_council_revoke_one_hint | B | BI-BAT | LOI F4 revoke_one + 2 mã (chỉ số ↔ mã không 1-1) ⇒ null |
| p3_council_seq | B | BI-BAT | LOI E1 fixture 02: 1 đề xuất, seq = last_resolved + 1 + 0 = 1, nhận diện accept_root của đúng gói -> {"ok":true,"short":"authority::accept_root","fn"… |
| p3_council_stale | B | BI-BAT | LOI D9 quá 7 ngày ⇒ stale -> {"yes":1,"no":0,"missing":1,"myVote":null,"isHead":true,"readyForMe":true,"canApprove":true,"canReject":true,"canExecute… |
| p3_council_call_arity | B | BI-BAT | LOI A2 authority::suspend_admin: có trong ENTRY_PARAMS, số đối số 1 = 2 |
| p3_recipients_chunk_65 | B | BI-BAT | LOI A1 N=65: ⌈65/64⌉ = 2 lời gọi get_recipients, mỗi lời gọi ≤ 64 địa chỉ, tổng địa chỉ = 65 -> 65 ; LOI A1 N=65: mọi dòng hợp lệ, authKey = khoá xác… |
| p3_recipients_no_dedupe | B | BI-BAT | LOI A2 địa chỉ trùng chỉ hỏi chuỗi MỘT lần (21 dòng, 10 địa chỉ ⇒ 1 lời gọi, 10 địa chỉ); kết quả đủ 21 dòng -> 21 21 ; LOI A2b địa chỉ hoa/thường cù… |
| p3_recipients_unread_as_ok | B | BI-BAT | LOI A5 chuỗi lỗi ⇒ NO_CHAIN_CHECK (không phải lỗi của người nhận, không bao giờ 'đạt') -> [{"problem":null,"authKey":"0xfbcf5051ddb7cfacf8799d595c5bf… |
| p3_batch_retry_4 | B | BI-BAT | LOI C3 3033 mãi ⇒ true sau 1 + 3 = 4 lượt (MAX_START_RETRY = 3) |
| p3_batch_part_size | B | BI-BAT | LOI B3 N=1024: 16 lời gọi get_recipients; dải 0..1023; 8 phần × 128 mục -> 16 4 ; LOI B3 N=1024: kiểm khô 8 lần (mỗi phần một lần) và tổng số lời gọi… |
| p3_batch_part_bytes | B | BI-BAT | LOI E4 mục ~500 KB ⇒ tối đa 3 mục/phần (3,3,1), mỗi phần < 1,8 MB -> 7 ; LOI E5 mục ~1 MB ⇒ mỗi phần 1 mục (hai mục ≥ 1,8 MB phải tách); mục đơn lẻ q… |
| p3_batch_offset | B | BI-BAT | LOI F3 offset dòng: phần 1 (chỉ số 1) ⇒ dòng 2; phần 3 bắt đầu ở dòng 3 (2+1): chỉ số 0 ⇒ dòng 4, chỉ số 1 ⇒ dòng 5; index null ⇒ lỗi chung -> {"byRo… |
| p3_batch_self_issue | B | BI-BAT | LOI D1 tự cấp cho chính ví ký ⇒ 'Dòng 2: ... không tự cấp' -> {} |
| p3_batch_dup_holder | B | BI-BAT | LOI D2 người nhận trùng ⇒ 'Dòng 3: ... trùng' -> {} |
| p3_batch_proof_check | B | BI-BAT | LOI D5 bằng chứng Merkle sai ⇒ 'Dòng 1: ... không dẫn tới gốc' -> {} ; LOI D5b gốc sai ⇒ mọi dòng báo Merkle |
| p3_batch_range_check | B | BI-BAT | LOI D10 start + count vượt 131072 (131070 + 3) ⇒ 'không còn đủ chỗ ... chỉ số kế tiếp 131070, cần thêm 3, tối đa 131072' -> [] |
| p3_batch_404_not_skipped | B | BI-BAT | LOI F2 404 ở phần đầu ⇒ skipped=true, DỪNG ngay (1 lời gọi), không vấn đề ; LOI F2b 404 ở phần giữa ⇒ cũng skipped=true, dừng |
| p3_batch_409_swallow | B | BI-BAT | LOI C6 isStartMismatchApi: 409 + 'chỉ số kế tiếp' ⇒ true; 409 khác / 400 cùng chữ / lỗi thường ⇒ false |
| p3_batch_next_service_first | B | BI-BAT | LOI B1 N=65: đúng 2 lời gọi get_recipients, 1 lời gọi next_index, đọc từ chuỗi (không gọi dịch vụ next) -> ["verifier_view::get_recipients","verifier… |
| p3_pending_idb_v1 | B | BI-BAT | FAIL 7a mo CSDL phien ban 2, co du hai kho 'pending' + 'batches' -> 1 v1 pending,batches ; FAIL 7b nang cap: kho 'batches' duoc tao them, rong; phien… |
| p3_pending_no_resume | B | BI-BAT | FAIL 7d dang ky gui dung than register; moi phan gui dung phan cua no theo thu tu ; FAIL 7e tiep tuc: KHONG dang ky lai, chi tai phan 2 va 3 (tu phan… |
| p3_pending_409_all | B | BI-BAT | FAIL 7f 409 khac khong phai 'da ghi nhan': ném lỗi, ghi rõ 'chua dang ky lo', ban ghi giu registered=false -> Lô đã neo trên chuỗi nhưng mới ghi chỉ … |
| p3_pending_no_save_progress | B | BI-BAT | FAIL 7e ban ghi duoc GIU voi registered=true, done=1 (tien do thuc su ghi xuong kho) -> {"r":true,"d":0} ; FAIL 7e tiep tuc: KHONG dang ky lai, chi t… |
| p3_pending_store_lost | B | BI-BAT | FAIL 7a mo CSDL phien ban 2, co du hai kho 'pending' + 'batches' -> 2 v2 pending ; FAIL 7b nang cap: kho 'batches' duoc tao them, rong; phien ban len… |
| p3_catalog_name_min_1 | B | BI-BAT | LOI C4 tên 1 ký tự / rỗng / toàn khoảng trắng ⇒ 'tên ngành dài 2..200 ký tự'; 2 ký tự ⇒ ổn ; LOI C8 thứ tự kiểm: lỗi mã báo trước lỗi tên cùng dòng; … |
| p3_catalog_no_total_stop | B | BI-BAT | LOI A1 250 mục ⇒ 3 trang (offset 0, 100, 200), limit luôn 100, đủ 250 mục đúng thứ tự -> /api-go/issuers/0xababababababababababababababababababababab… |
| p3_catalog_put_as_post | B | BI-BAT | LOI D1 PUT /api-go/issuer/majors, thân {majors:[…]} đúng danh sách, JSON -> {"method":"POST","url":"/api-go/issuer/majors","auth":"Bearer tok-xyz","c… |
| p3_catalog_authed_read | B | BI-BAT | LOI A3 tuyến công khai: KHÔNG gửi Authorization dù đang đăng nhập (máy chủ không biết ai tra danh mục của ai) -> ["Bearer tok-1","Bearer tok-1","Bear… |
| p3_catalog_dup_code | B | BI-BAT | LOI C7 trùng mã ⇒ 'Dòng 3: mã ngành 7480201 bị trùng' (dòng của bản trùng thứ hai) |
| p3_catalog_bytes_len | B | BI-BAT | LOI C6 đếm theo KÝ TỰ Unicode, không theo byte: 200 chữ có dấu (400 byte UTF-8) ổn; 150 ký tự emoji ổn (đếm theo điểm mã, 1 emoji = 1) |
| p3_catalog_401_no_clear | B | BI-BAT | LOI D5 401 ⇒ ném ApiError(401, thông điệp máy chủ) VÀ xoá phiên (session.get() = null) -> ApiError: Phiên đã hết hạn tok-xyz |
| p3_csv_delim | B | BI-BAT | LOI A4 tự nhận ';' khi dòng đầu nhiều ';' hơn ','; không có xuống dòng cuối vẫn đủ bản ghi ; LOI A5 dấu ',' nằm trong ngoặc kép không tính khi nhận d… |
| p3_csv_bom | B | BI-BAT | LOI A6 BOM bị bỏ; CRLF; ô đầu là 'a' (không dính BOM) |
| p3_csv_dup | B | BI-BAT | LOI D8 trùng người nhận: dòng 3 'trùng với dòng 2' (so địa chỉ chuẩn hoá, hoa/thường), dòng 4 cũng trỏ về dòng 2; dòng đầu sạch -> [[],[],[]] |
| p3_csv_max_1023 | B | BI-BAT | LOI C4 trần: 1024 dòng ⇒ nhận đủ 1024; 1025 ⇒ lỗi chung 'quá trần 1024 dòng', không hàng -> 0 Tệp có 1025 dòng, quá trần 1024 dòng của một lô — hãy c… |
| p3_csv_quote | B | BI-BAT | LOI A2 ô trong ngoặc kép chứa dấu phẩy và "" ⇒ x,y và say "hi" -> [{"line":1,"cells":["a","x,y","say \"hi\"\"\""]}] ; LOI D11 họ tên trong ngoặc kép … |
| p3_csv_date_future | B | BI-BAT | LOI D14 ngày sinh tương lai / trước 1900 ⇒ lỗi; ô ngày sinh trống ⇒ 'Thiếu giá trị: Ngày sinh' (không báo 'ngày có thật') -> [[],["Ngày sinh phải là … |
| p3_csv_template_valid | B | BI-BAT | LOI F3 dòng ví dụ CỐ Ý không hợp lệ: địa chỉ giữ chỗ bị báo ⇒ nhập nhầm tệp mẫu không tạo văn bằng -> [] |
| p3_csv_class_canon | B | BI-BAT | LOI D7 xếp loại gõ khác hoa/thường/dấu đưa về đúng giá trị danh mục (Giỏi, Khá, Xuất sắc); không lỗi -> ["gioi","KHÁ","Xuat sac"] |
| p3_qr_shortlink_leak | B | BI-BAT | LOI G5 lien ket la (khong co /verify/): chi bo phan sau '#', van khong lo khoa |
| p3_qr_shortlink_fulltoken | B | BI-BAT | LOI G1 shortLink = goc + 8 ky tu dau token + '…' -> https://vnu-trust.example/verify/JmuA6OR1W1nQvNjewlsUCj97Q25Sc-Q1… ; LOI G3 shortLink KHONG chua … |
| p3_vcdisplay_no_majorcode | B | BI-BAT | LOI van bang v3: 8 dong, 'Mã ngành' ngay truoc 'Ngành' -> Họ và tên/Ngày sinh/Mã sinh viên/Ngành/Khoa hoặc trường/Năm tốt nghiệp/Xếp loại/vnu:majorCo… |
| p3_vcbuild_major_re | B | BI-BAT | LOI ma nganh 6 chu so => 'Mã ngành phải đúng 7 chữ số' ; LOI ma nganh 8 chu so / chu / co khoang trang trong => cung loi |
| p3_vcbuild_postgrad | B | BI-BAT | LOI sau dai hoc (postgrad): xep loai TRONG duoc phep |
| p3_vcbuild_class_list | B | BI-BAT | LOI xep loai ngoai danh muc => nêu danh muc theo thu tu ; LOI xep loai: so khop CHINH XAC (khac hoa/thuong/dau bi tu choi; viec chuan hoa lam o CSV/g… |
| p3_vcbuild_major_catalog | B | BI-BAT | LOI danh muc nganh CO muc: ma ngoai danh muc => 'không có trong danh mục ngành của đơn vị cấp' |
| p3_vpreq_label_v1 | B | BI-BAT | LOI A2 chu ky phu nhan mien v2 + ban tuan tu hoa tat dinh (kiem doc lap bang ed25519) ; LOI A2 chu ky v2 KHONG khop nhan v1 cu (chu ky cu khong dung … |
| p3_vpreq_v1_accepted_msg | B | BI-BAT | LOI B5 ma phien ban 1 => tu choi, cau noi ro 'phien ban cu' (xin yeu cau moi), khac cau chung -> Liên kết hoặc mã QR này không phải yêu cầu xác minh … |
| p3_vpreq_op_free | B | BI-BAT | LOI H2 phep so SAI truong => khong hop le (op co dinh theo truong: majorCode+gte, classification+in, year+in, issuer+between) |
| p3_vpreq_year_order | B | BI-BAT | LOI H7 graduationYear: [lo,hi] nguyen, 1950 <= lo <= hi <= nam sau; dao nguoc, 1949, nam+2, thap phan, 3 phan tu => khong; lo = hi duoc ; LOI H13 ma … |
| p3_vpreq_max_cond | B | BI-BAT | LOI H8 toi da 6 dieu kien moi yeu cau: 6 ky duoc, 7 bi tu choi truoc khi ky; rong => tu choi ; LOI H16 tao yeu cau co dieu kien sai (7 dieu kien) => … |
| p3_vpreq_sig_no_cond | B | BI-BAT | LOI A2 chu ky phu nhan mien v2 + ban tuan tu hoa tat dinh (kiem doc lap bang ed25519) ; LOI H12 sua gia tri dieu kien trong ma gon ma giu nguyen chu … |
| p3_vpreq_major_len | B | BI-BAT | LOI H5 majorCode: 1..10 ma, moi ma dung 7 chu so, khong trung |
| p3_match_year_excl | B | BI-BAT | FAIL between đóng hai đầu: [2026,2026] với 2026 ⇒ đạt; [2020,2026] ⇒ đạt; [2026,2030] ⇒ đạt; [2027,2030] và [2020,2025] ⇒ không |
| p3_match_gte_strict | B | BI-BAT | FAIL gte theo rank: Xuất sắc ≥ Giỏi, Giỏi ≥ Giỏi đạt; Khá ≥ Giỏi, Trung bình ≥ Khá không đạt |
| p3_match_together | B | BI-BAT | FAIL điều kiện thoả trên MỘT văn bằng ⇒ together=true; hai văn bằng mỗi cái thoả một điều kiện ⇒ từng điều kiện met nhưng together=false ; FAIL answe… |
| p3_match_undisclosed_ok | A | BI-BAT | FAIL không tiết lộ thuộc tính được đặt điều kiện ⇒ KHÔNG đạt dù giá trị thật thoả: 'Mã ngành không được tiết lộ' -> {"ok":true,"why":"Mã ngành không … |
| p3_match_pending_unmet | B | BI-BAT | FAIL chuỗi không trả lời: điều kiện 'unknown' (không 'unmet'), state=null, không bao giờ đạt -> {"state":null,"types":[{"bit":1,"state":"unknown"}],"… |
| p3_match_majorcode_field | B | BI-BAT | FAIL loại 1: fieldsOfType đúng bằng các mục văn bằng cấp ra -> [["vnu:fullName","vnu:dateOfBirth","vnu:studentId","vnu:major","vnu:faculty","vnu:grad… |
| p3_match_issuer_from_vc | B | BI-BAT | FAIL issuer in: đơn vị cấp nằm trong danh sách ⇒ đạt; ngoài ⇒ không đạt, nêu lý do ; FAIL đơn vị cấp thứ hai (có trong danh sách) đạt; đơn vị ngoài d… |
| p3_match_null_state | A | BI-BAT | FAIL chuỗi không trả lời: chưa kiểm được, không xanh và cũng không nói thiếu -> {"state":false,"types":[{"bit":1,"state":"unknown"}],"fields":[{"name… |
| p3_bcs_utf8_throw | B | BI-BAT | FAIL decode từ chối: tên module không phải UTF-8 → The encoded data was not valid for encoding utf-8 ; FAIL decode từ chối: tên hàm không phải UTF-8 … |
| p3_bcs_drop_rejected | B | BI-BAT | FAIL mọi hàm framework đã khai (4, gồm execute_rejected_transaction) có trong ENTRY_PARAMS → multisig_account::execute_rejected_transaction |
| p3_chain_no_verifier_view | B | BI-BAT | FAIL 9. moveAbortCode nhan module verifier_view, ma 4005 ; FAIL 9. verifier_view ma 4005 dich dung -> nhan: "Giao dịch thất bại: 0x162c…541e::verifie… |
| p3_chain_no_1007 | B | BI-BAT | FAIL 10. mọi mã errors.move đều có câu dịch (không còn mã nào chưa dịch) -> ["1007:E_ISSUER_NOT_SUSPENDED"] ; FAIL 10. 1007 có câu dịch riêng, nói 'k… |
| p3_chain_0x1_any | B | BI-BAT | FAIL 10. module lạ (coin, multisig_account, unknown) ở 0x1 hoặc gói ⇒ moveAbortCode = null -> [null] |
| p3_did_former_signer | B | BI-BAT | FAIL K-b người ký NGOÀI danh sách hiện tại (đã rời hội đồng) ⇒ vẫn ĐẠT nhưng formerSigner=true (cảnh báo approver-left-council) -> {"problem":null,"u… |
| p3_did_owners_null_pass | B | BI-BAT | FAIL K-c owners null hoặc view ném lỗi ⇒ unread=true, KHÔNG đạt (problem khác null) — không bao giờ coi là đạt khi chuỗi im lặng -> [{"problem":null,… |
| p3_did_always_ask_owners | B | BI-BAT | FAIL K-e ví đơn: khoá ký suy ra đúng approvedBy ⇒ ĐẠT và KHÔNG gọi getMultisigOwners (đếm 0 — không tốn lời gọi cho ví đơn) -> {"problem":null,"unrea… |
| p3_did_single_pass | B | BI-BAT | FAIL K-d chuỗi trả 'single' (ví đơn) mà khoá ký lệch approvedBy ⇒ KHÔNG đạt (SIGNER_NOT_APPROVER), unread=false -> {"problem":null,"unread":false,"fo… |
| p3_verify_notmultisig_anyaddr | B | BI-BAT | FAIL K-g2 thân lỗi thật nhưng của ĐỊA CHỈ KHÁC (không phải địa chỉ vừa hỏi) ⇒ null (không coi là ví đơn) -> single |
| p3_verify_notmultisig_500 | B | BI-BAT | FAIL K-g2 thân lỗi thật nhưng của ĐỊA CHỈ KHÁC (không phải địa chỉ vừa hỏi) ⇒ null (không coi là ví đơn) -> single |
| p3_verify_maxinflight_4 | A | BI-BAT | LOI A 12 lời gọi song song, 3 lời gọi đầu treo rồi lỗi => tất cả null (chuỗi không trả lời) -> [true,true,true,false,false,false,false,false,false,fa… |
| p3_verify_chunk_17 | B | BI-BAT | LOI D m=17 gốc trong một bản trình bày => 2 lời gọi get_verify_bundle_multi (⌈17/16⌉), mỗi lời gọi <= 16 gốc, đủ m gốc không lặp, overallValid=true -… |
| p3_verify_reset_noop | B | BI-BAT | LOI A3 resetChainBreaker (nút Kiểm lại): lời gọi tiếp theo lại được thử và trả lời -> back=null them=0 ; LOI B 6 bản trình bày hợp lệ, dùng chung cha… |
| p3_verify_fastfail_20000 | B | BI-BAT | LOI A 12 lời gọi song song, 3 lời gọi đầu treo rồi lỗi => tất cả null (chuỗi không trả lời) -> [true,true,true,false,false,false,false,false,false,fa… |
| p3_holder_no_reset | B | BI-BAT | LOI G1 nút 'Kiểm lại trạng thái' gọi resetChainBreaker() RỒI mới statuses.refetch() (đúng thứ tự) -> void statuses.refetch(); |
| p3_acctkey_native | B | BI-BAT | FAIL F1 12 tu moi dan ve dia chi cu, khong phai dia chi suy ra ; FAIL F4 may moi, 12 tu moi: ra dung vi, dang nhap duoc, khong ghi danh dia chi suy ra |
| p3_bits_not_msb | B | BI-BAT | LOI C1 bit 0,3 thu hồi; 1 tạm ngưng; 2 sạch ⇒ revoked, suspended, valid, revoked -> valid,valid,valid,valid ; LOI C1 overallValid=false (có văn bằng … |
| p3_bits_slice_len_unchecked | B | BI-BAT | LOI B5 lát bit sai độ dài ⇒ 'Văn bằng chưa bị thu hồi' null cho cả 3 văn bằng, trạng thái 'unknown', overallValid=null -> [[true,true,true],true] ; L… |
| p3_batch_chunk_65 | B | BI-BAT | LOI F4 130 gốc ⇒ 3 lời gọi (⌈130/64⌉), mỗi lời gọi <= 64 gốc; cả 130 'active' -> 2 |
| p3_held_ignored | B | BI-BAT | LOI C2 lô bị tạm giữ ⇒ mọi văn bằng 'suspended' nhãn 'Lô đang tạm ngưng'; phép 'Gốc Merkle không bị tạm ngưng' false, code root-held -> [{"state":"va… |
| p3_key_status0_accepted | B | BI-BAT | LOI D2 có lịch sử, trạng thái 0 (không biết) ⇒ không đạt: phép chữ ký đơn vị passed=false; cảnh báo 'thời điểm dùng khoá' không có; overallValid=fals… |
| p3_key_at_anchor_not_compared | B | BI-BAT | LOI D2 ví đã đổi khoá, có lịch sử, khoá ký ≠ khoá lúc neo: phép chữ ký đơn vị passed=false; cảnh báo 'thời điểm dùng khoá' không có; overallValid=fal… |
| p3_key_status2_no_warning | B | BI-BAT | LOI D2 có lịch sử, khoá khớp, trạng thái 2 (đổi khoá ngoài hệ thống) ⇒ đạt kèm cảnh báo: phép chữ ký đơn vị passed=true; cảnh báo 'thời điểm dùng kho… |
| p3_key_status2_identity_any_status | B | BI-BAT | LOI D2g status 1 (chắc chắn) + khoá không suy ra địa chỉ ⇒ không đạt và KHÔNG gọi getIdentity (dù authKey khớp): phép chữ ký passed=false; cảnh báo '… |
| p3_wait_failed_tx_ok | B | BI-BAT | FAIL giao dịch thường thất bại ⇒ ném câu tiếng Việt kèm mã 1003 -> {"ok":true,"v":{"hash":"0x00000000000000000000000000000000000000000000000000000000… |
| p3_wait_pending_returned | B | BI-BAT | FAIL pending rồi xong ⇒ ok sau ≥ 1 lượt hỏi (2 lần gọi fullnode) -> hits=1 |
| p3_wait_exec_failed_ignored | B | BI-BAT | FAIL 31: thông điệp nêu 'mã lỗi 2006' và câu dịch từ ABORT_MESSAGES -> Giao dịch đa chữ ký không có sự kiện thực thi thành công — việc bên trong chưa… |
| p3_wait_no_succeeded_ok | B | BI-BAT | FAIL multisig, KHÔNG có sự kiện nào ⇒ ném 'không có sự kiện thực thi thành công' (điều kiện executor==sender không làm lọt) -> {"ok":true,"v":{"hash"… |
| p3_wait_executor_unchecked | B | BI-BAT | FAIL Succeeded có executor ≠ sender giao dịch ⇒ ném -> {"ok":true,"v":{"hash":"0x000000000000000000000000000000000000000000000000000000000000000d","s… |
| p3_ms_bcs_variant | B | BI-BAT | FAIL 30: signingMessage(MultisigTx có payload) == response_hex của encode_submission thật (từng byte) → ví 0xb5e97db07fa0bd0e5598aa3643a9bc6f6693bddc… |
| p3_ms_bcs_payload_tag | B | BI-BAT | FAIL 30: signingMessage(MultisigTx có payload) == response_hex của encode_submission thật (từng byte) → ví 0xb5e97db07fa0bd0e5598aa3643a9bc6f6693bddc… |
| p3_ms_bcs_payload_optional | B | BI-BAT | FAIL 04b: thực thi KHÔNG kèm payload (fullnode vẫn mã hoá được) ⇒ ví từ chối ký → Cannot read properties of undefined (reading 'function') ; FAIL Mul… |
| p3_ms_bcs_0x1_unchecked | B | BI-BAT | FAIL multisig_account tạo ở gói vnu (địa chỉ ≠ 0x1) ⇒ ném 'chỉ hợp lệ ở địa chỉ 0x1' → không ném ; FAIL encodeMultisigInnerPayload cũng từ chối multi… |
| p3_ms_decode_unknown_fn | B | BI-BAT | FAIL decode từ chối: hàm lạ (authority::transfer_all) → Cannot read properties of undefined (reading 'length') ; FAIL decode từ chối: module lạ → Can… |
| p3_ms_decode_arg_count | B | BI-BAT | FAIL decode từ chối: sai số đối số (accept_root khai 1 đối số) → Payload đa chữ ký không nhận diện được (thừa byte) ; FAIL decode từ chối: sai số đối… |
| p3_ms_decode_trailing | B | BI-BAT | FAIL decode từ chối: thừa byte → không ném |
| p3_vault_identity_key_retired_ignored | B | BI-BAT | LOI them 1 khoa cu => khoa doi ; LOI 1 vs 2 khoa cu => khac nhau |
| p3_vault_identity_key_pub_ignored | B | BI-BAT | LOI doi publicKeyHex => khoa doi |
| p3_issuable_types_unfiltered | B | BI-BAT | LOI IS2 mat na 16: chi Chung chi ngan han -> 1,2,4,8,16 ; LOI IS3 mat na 24: Bang diem + Chung chi -> 1,2,4,8,16 |
| rv_council_canapprove_unrecognized | B | BI-BAT | LOI I1 đề xuất không nhận diện được (!rec.ok) ⇒ canApprove = false (không bỏ phiếu thuận cho thứ không đọc được) -> {"yes":1,"no":0,"missing":1,"myVo… |
| rv_approval_no_hash_eq | B | BI-BAT | LOI I4 băm đối số lệch băm chứng thư (sha3) ⇒ chặn -> {"ok":true,"name":"Truong A","code":"TA"} ; LOI I4b chứng thư bị sửa sau khi neo băm (nội dung … |
| rv_approval_no_addr_eq | B | BI-BAT | LOI I5 địa chỉ đơn vị đối số ≠ địa chỉ trong chứng thư ⇒ chặn -> {"ok":true,"name":"Truong A","code":"TA"} |
| rv_approval_no_mask_eq | B | BI-BAT | LOI I6 mặt nạ đối số ≠ mặt nạ trong chứng thư (chứng thư 63, đề xuất 7; băm khớp vì băm lấy theo chứng thư) ⇒ chặn -> {"ok":true,"name":"Truong A","c… |
| rv_approval_no_exp_eq | B | BI-BAT | LOI I7 hạn đối số ≠ hạn trong chứng thư ⇒ chặn -> {"ok":true,"name":"Truong A","code":"TA"} |
| rv_ranks_flipped | B | BI-BAT | FAIL gte theo rank: Xuất sắc ≥ Giỏi, Giỏi ≥ Giỏi đạt; Khá ≥ Giỏi, Trung bình ≥ Khá không đạt ; FAIL gte: ranks máy chủ có giá trị ngoài hằng (A, B) ⇒… |
| rv_ranks_cmp_strict | B | BI-BAT | FAIL gte theo rank: Xuất sắc ≥ Giỏi, Giỏi ≥ Giỏi đạt; Khá ≥ Giỏi, Trung bình ≥ Khá không đạt |
| rv_status_missing_batch_revoked | B | BI-BAT | LOI F1 trạng thái từng văn bằng: bit thu hồi/tạm ngưng, lô giữ ⇒ suspended, lô thu hồi ⇒ revoked, ngoài dải ⇒ unknown, lát sai ⇒ unknown, thiếu gốc/c… |

## 3. UI (76 mục)

- 5 mục nhóm A: `z1` chuyển thành đột biến TS `z1_card_trusted_not_false` (`verifyView.ts`, bắt bởi `verify-view-check`, ca `2b-c chuoi null…`); `v2`, `y3`, `n2`, `yc1` giữ ở `core.py --kind ui` (logic nằm trong thành phần `.tsx`, không có ca TS để bắt).
- 71 mục còn lại bỏ vì chỉ kiểm BỐ CỤC hoặc NHÃN hiển thị (có nút, chữ, dải màu hay không), không phải rào quyền hay rào xác minh: bỏ chúng thì kết luận của hệ thống không đổi. Rào thật đã nằm ở tầng Move, Go và TS (verify, vault, vpRequest, council…); ca e2e trình duyệt (`tests/e2e-ui/run.sh`) vẫn chạy đủ.
- Tra danh sách: bảng `MUT` trong `engine/ui.py`.


## Ghi chú / ngoại lệ

- `G-roster-per-address` (nhóm C, còn trong `core.py`): ở lượt 23/12 mục này chỉ "bị bắt" vì test Go của `handlers` treo tới hạn 600 s (đột biến làm vòng đọc không dừng), KHÔNG có ca nêu tên rào. Cần một ca đếm lời gọi theo địa chỉ có giới hạn thời gian; tới khi đó giữ ở lõi và chạy chậm (~10 phút).
- Bốn mục `G-mig-lookup-address`, `G-mig-lookup-unknown`, `G-mig-stats-dids`, `G-mig-cid-nonempty` là nhóm B (đã bị bắt bởi ca `security-regression.mjs` nêu đúng rào, xem bảng 1.2); năm mục `G-mig-challenge-once`, `G-mig-auth-signature`, `G-mig-jwt-signature`, `G-mig-didsave-owner`, `G-mig-offline-issuer-blocked` là nhóm A (đăng nhập/phiên/quyền) và được giữ.
- Báo cáo 146.2 ghi `G-up-dup-index`; tên thật trong bảng là `V3-up-dup-index`.

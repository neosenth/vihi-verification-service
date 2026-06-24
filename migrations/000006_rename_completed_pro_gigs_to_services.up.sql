-- Rename the gig-era policy column to the service wording. The
-- government-ID-required-after-N-completed-work policy now counts completed
-- pro services, not gigs.
ALTER TABLE user_verification_summaries
    RENAME COLUMN completed_pro_gigs_count TO completed_pro_services_count;

-- Keep the auto-generated CHECK constraint name aligned with the new column.
ALTER TABLE user_verification_summaries
    RENAME CONSTRAINT user_verification_summaries_completed_pro_gigs_count_check
    TO user_verification_summaries_completed_pro_services_count_check;

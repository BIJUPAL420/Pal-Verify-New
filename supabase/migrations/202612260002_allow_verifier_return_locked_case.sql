-- PAL VERIFY: allow the assigned Verifier to return a case without editing locked case details.
-- Run this migration in the active Supabase project: yqqgaoacoactdsdkaaql.

CREATE OR REPLACE FUNCTION public.prevent_non_admin_case_edit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public'
AS $function$
BEGIN
  -- Once completed, nobody may update any field, including Admin.
  IF OLD.status = 'Completed' THEN
    RAISE EXCEPTION 'Completed cases are locked and cannot be edited.'
      USING ERRCODE = '42501';
  END IF;

  -- Trusted server/database work.
  IF auth.uid() IS NULL THEN
    RETURN NEW;
  END IF;

  -- Admin may ONLY change the Supervisor assignment.
  IF public.current_role() = 'admin'
     AND (to_jsonb(NEW) - 'supervisor_id' - 'updated_at')
         = (to_jsonb(OLD) - 'supervisor_id' - 'updated_at') THEN
    RETURN NEW;
  END IF;

  -- Company may ONLY assign/change Supervisor on its own cases.
  IF public.current_role() = 'company'
     AND OLD.created_by = auth.uid()
     AND NEW.created_by = OLD.created_by
     AND (to_jsonb(NEW) - 'supervisor_id' - 'updated_at')
         = (to_jsonb(OLD) - 'supervisor_id' - 'updated_at') THEN
    RETURN NEW;
  END IF;

  -- Assigned Supervisor may ONLY assign/change Verifier.
  IF public.current_role() = 'supervisor'
     AND OLD.supervisor_id = auth.uid()
     AND NEW.supervisor_id = OLD.supervisor_id
     AND (to_jsonb(NEW) - 'verifier_id' - 'updated_at')
         = (to_jsonb(OLD) - 'verifier_id' - 'updated_at') THEN
    RETURN NEW;
  END IF;

  -- Assigned Supervisor may mark a case Completed only after reviewing its report.
  IF public.current_role() = 'supervisor'
     AND OLD.supervisor_id = auth.uid()
     AND NEW.supervisor_id = OLD.supervisor_id
     AND NEW.status = 'Completed'
     AND OLD.status IS DISTINCT FROM 'Completed'
     AND (to_jsonb(NEW) - 'status' - 'updated_at')
         = (to_jsonb(OLD) - 'status' - 'updated_at')
     AND EXISTS (
       SELECT 1
       FROM public.field_reports fr
       WHERE fr.case_id = OLD.id
         AND fr.reviewed_by = auth.uid()
         AND fr.reviewed_at IS NOT NULL
     ) THEN
    RETURN NEW;
  END IF;

  -- Verifier may return their own assigned case only after the return reason
  -- has been recorded by return_case_to_supervisor in this same transaction.
  IF public.current_role() = 'verifier'
     AND OLD.verifier_id = auth.uid()
     AND NEW.verifier_id IS NULL
     AND NEW.supervisor_id IS NOT DISTINCT FROM OLD.supervisor_id
     AND NEW.status = 'Pending'
     AND (to_jsonb(NEW) - 'verifier_id' - 'status' - 'updated_at')
         = (to_jsonb(OLD) - 'verifier_id' - 'status' - 'updated_at')
     AND EXISTS (
       SELECT 1
       FROM public.case_returns cr
       WHERE cr.case_id = OLD.id
         AND cr.verifier_id = auth.uid()
         AND cr.supervisor_id = OLD.supervisor_id
     ) THEN
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'Case details are locked. Only authorized changes are allowed.'
    USING ERRCODE = '42501';
END;
$function$;

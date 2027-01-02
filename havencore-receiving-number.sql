-- HAVENCORE FINANCE: unique internal receiving numbers
-- Demo identifier only; this does not create bank accounts or enable interbank payments.
CREATE TABLE IF NOT EXISTS public.hc_receiving_numbers (
  user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  receiving_number text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.hc_receiving_numbers ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.hc_assign_receiving_number(p_user_id uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, auth AS $$
DECLARE v_number text; v_inserted integer;
BEGIN
  SELECT receiving_number INTO v_number FROM public.hc_receiving_numbers WHERE user_id=p_user_id;
  IF v_number IS NOT NULL THEN RETURN v_number; END IF;
  LOOP
    v_number := 'HC-' || lpad(floor(random()*1000000000000)::bigint::text,12,'0');
    INSERT INTO public.hc_receiving_numbers(user_id,receiving_number)
    VALUES(p_user_id,v_number) ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted=1 THEN RETURN v_number; END IF;
    SELECT receiving_number INTO v_number FROM public.hc_receiving_numbers WHERE user_id=p_user_id;
    IF v_number IS NOT NULL THEN RETURN v_number; END IF;
  END LOOP;
END; $$;

CREATE OR REPLACE FUNCTION public.hc_on_auth_user_created()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, auth AS $$
BEGIN
  PERFORM public.hc_assign_receiving_number(NEW.id);
  RETURN NEW;
END; $$;

DROP TRIGGER IF EXISTS hc_create_receiving_number ON auth.users;
CREATE TRIGGER hc_create_receiving_number AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.hc_on_auth_user_created();

DO $$ DECLARE u record; BEGIN
  FOR u IN SELECT id FROM auth.users
    WHERE NOT EXISTS (SELECT 1 FROM public.hc_receiving_numbers n WHERE n.user_id=auth.users.id)
  LOOP PERFORM public.hc_assign_receiving_number(u.id); END LOOP;
END; $$;

CREATE OR REPLACE FUNCTION public.hc_get_my_receiving_number()
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, auth AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'You must be signed in.'; END IF;
  RETURN public.hc_assign_receiving_number(auth.uid());
END; $$;

REVOKE ALL ON FUNCTION public.hc_assign_receiving_number(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.hc_on_auth_user_created() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.hc_get_my_receiving_number() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.hc_get_my_receiving_number() TO authenticated;

-- Resolve an internal receiving number to the customer's registered display name.
-- Only authenticated users can call this; only the name is returned.
CREATE OR REPLACE FUNCTION public.hc_lookup_transfer_recipient(p_receiving_number text)
RETURNS TABLE(full_name text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth
AS $$
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'You must be signed in.';
  END IF;
  IF p_receiving_number IS NULL OR length(trim(p_receiving_number)) < 8 THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT COALESCE(NULLIF(trim(u.raw_user_meta_data->>'full_name'), ''), split_part(u.email, '@', 1))::text
    FROM public.hc_receiving_numbers n
    JOIN auth.users u ON u.id = n.user_id
    WHERE upper(n.receiving_number) = upper(trim(p_receiving_number))
      AND n.user_id <> auth.uid()
    LIMIT 1;
END;
$$;

REVOKE ALL ON FUNCTION public.hc_lookup_transfer_recipient(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.hc_lookup_transfer_recipient(text) TO authenticated;

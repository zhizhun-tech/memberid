-- IDs in protocol documents keep their public spelling. Decode parameters, never
-- indexed columns, when looking up a row by its public ID.
CREATE FUNCTION resource_uuid(encoded text, prefix text) RETURNS uuid
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
    alphabet constant text := '0123456789bcdfghjkmnpqrstvwxz';
    n numeric := 0;
    digit integer;
    hex text := '';
    result uuid;
BEGIN
    IF octet_length(encoded) <> length(prefix)+28 OR left(encoded,length(prefix)+1) <> prefix||'_' THEN
        RETURN NULL;
    END IF;
    FOR i IN 1..27 LOOP
        digit := strpos(alphabet,substr(encoded,length(prefix)+1+i,1))-1;
        IF digit < 0 THEN RETURN NULL; END IF;
        n := n * 29 + digit;
    END LOOP;
    FOR i IN 1..4 LOOP
        hex := lpad(to_hex(mod(n,4294967296)::bigint),8,'0') || hex;
        n := div(n,4294967296);
    END LOOP;
    result := hex::uuid;
    IF n <> 0 OR uuid_extract_version(result) IS DISTINCT FROM 7 THEN RETURN NULL; END IF;
    RETURN result;
END;
$$;

CREATE FUNCTION resource_id(value uuid, prefix text) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
    alphabet constant text := '0123456789bcdfghjkmnpqrstvwxz';
    raw bytea := uuid_send(value);
    n numeric := 0;
    suffix text := '';
BEGIN
    FOR i IN 0..15 LOOP
        n := n*256 + get_byte(raw,i);
    END LOOP;
    FOR i IN 1..27 LOOP
        suffix := substr(alphabet,mod(n,29)::int+1,1) || suffix;
        n := div(n,29);
    END LOOP;
    RETURN prefix||'_'||suffix;
END;
$$;

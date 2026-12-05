-- StorageForge schema v95 · postgres: what Set up again set aside on an agent's host, kept until an apply puts a manifest in place
-- (sfagent.finish_setup_again). Setting an agent up again moves aside a manifest the controller cannot vouch for, and the delivery
-- the receiver hands out goes with it, since the agent holds no manifest any more. The delivery was also the only record of which
-- plugins the agent ran, and saving its Plugins unchanged, or Set up again, apply those: without this the next try applied none.
-- manifest_aside: JSON {"outcome": "set-aside" or "none", "sha256", "counter", "plugins": [names this controller had on record]}.
-- NULL: nothing set aside since the last apply. The receiver never reads it, so its role (agentreceiver grant ROLE, which may read
-- only the columns of agents it was granted) is given nothing here. Nothing here is secret.
ALTER TABLE agents ADD COLUMN manifest_aside TEXT;

INSERT INTO schema_version (version, name, applied_at)
VALUES (95, 'agent_manifest_aside', EXTRACT(EPOCH FROM now())::BIGINT);

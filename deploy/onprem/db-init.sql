-- Eseguito da db-init a ogni `docker compose up`: idempotente.
-- Crea il database (se manca: su un BACPAC importato esiste già) e il login
-- dell'applicazione, che NON è sa. db_owner serve perché l'app crea e migra lo
-- schema da sola all'avvio (bootstrap.create_schema).
SET NOCOUNT ON;

IF DB_ID(N'$(DB_NAME)') IS NULL
    CREATE DATABASE [$(DB_NAME)];
GO

-- CHECK_POLICY OFF: la password è casuale e lunga (openssl rand -hex 24), ma
-- solo cifre e minuscole, che la regola di complessità di SQL Server rifiuta.
IF SUSER_ID(N'$(DB_APP_USER)') IS NULL
    CREATE LOGIN [$(DB_APP_USER)] WITH PASSWORD = N'$(DB_APP_PASSWORD)',
        DEFAULT_DATABASE = [$(DB_NAME)], CHECK_POLICY = OFF;
ELSE
    -- Riallinea la password a quella del .env (rotazione = cambiare .env + up).
    ALTER LOGIN [$(DB_APP_USER)] WITH PASSWORD = N'$(DB_APP_PASSWORD)', CHECK_POLICY = OFF;
GO

USE [$(DB_NAME)];
GO

-- Dopo un import BACPAC l'utente può esistere orfano (SID del vecchio server).
IF DATABASE_PRINCIPAL_ID(N'$(DB_APP_USER)') IS NULL
    CREATE USER [$(DB_APP_USER)] FOR LOGIN [$(DB_APP_USER)];
ELSE
    ALTER USER [$(DB_APP_USER)] WITH LOGIN = [$(DB_APP_USER)];
GO

IF IS_ROLEMEMBER(N'db_owner', N'$(DB_APP_USER)') = 0
    ALTER ROLE db_owner ADD MEMBER [$(DB_APP_USER)];
GO

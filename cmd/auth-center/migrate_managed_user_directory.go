package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	ma "iwut-auth-center/internal/adapter/mongo"
	"iwut-auth-center/internal/config"
)

func migrateManagedUserDirectory(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "apply" && args[0] != "status" && args[0] != "invalidate" {
		return errors.New("usage: auth-center migrate-managed-user-directory apply|status|invalidate")
	}
	env := func(key, fallback string) string {
		if v, ok := os.LookupEnv(key); ok {
			return v
		}
		return fallback
	}
	client, err := ma.NewClient(env(config.MongoURIEnv, config.DefaultMongoURI))
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = client.Disconnect(ctx)
	}()
	db, err := ma.NewDatabase(client, env(config.MongoDatabaseEnv, config.DefaultMongoDatabase))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	auth, err := ma.NewAuthenticationRepository(db, 1, 1)
	if err != nil {
		return err
	}
	migration := ma.NewManagedUserDirectoryMigration(auth)
	if args[0] == "apply" {
		for _, ensure := range []func(context.Context) error{
			func(ctx context.Context) error { return ma.EnsureAuthenticationSchema(ctx, db) },
			func(ctx context.Context) error { return ma.EnsurePrincipalSchema(ctx, db) },
			func(ctx context.Context) error { return ma.EnsureDeveloperApplicationSchema(ctx, db) },
		} {
			if err := ensure(ctx); err != nil {
				return err
			}
		}
		state, err := migration.Migrate(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(state)
	}
	if args[0] == "invalidate" {
		if err := migration.Invalidate(ctx); err != nil {
			return err
		}
	}
	state, err := migration.Status(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(state)
}

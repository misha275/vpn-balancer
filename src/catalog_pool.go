package main

import (
	"context"
	"crypto/sha1"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const catalogSourcePrefix = "catalog-source:"
const catalogServerPrefix = "catalog-server:"

func catalogNodeID(id int64) string {
	return fmt.Sprintf("%x", sha1.Sum([]byte("catalog-node:"+strconv.FormatInt(id, 10))))
}

// Catalog nodes can be selected explicitly without joining either legacy pool.
func (s *Store) activeCatalogNodes(ctx context.Context, cfg *Config) ([]*Node, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.id,c.name,c.link,COALESCE(c.source_id,0)
		FROM custom_nodes c LEFT JOIN ext_sources e ON e.id=c.source_id
		WHERE c.enabled AND (c.source_id IS NULL OR e.enabled) ORDER BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sources := map[string]string{}
	batch := &pgx.Batch{}
	for rows.Next() {
		var id, source int64
		var name, link string
		if err := rows.Scan(&id, &name, &link, &source); err != nil {
			return nil, err
		}
		n := parseLink(link)
		if n == nil || n.Outbound == nil {
			continue
		}
		n.ID = catalogNodeID(id)
		if source == 0 {
			sources[n.ID] = "manual"
		} else {
			sources[n.ID] = catalogSourcePrefix + strconv.FormatInt(source, 10)
		}
		batch.Queue(`INSERT INTO nodes(id,name,type,server,port,outbound,link,catalog_only) VALUES($1,$2,$3,$4,$5,$6,$7,true)
			ON CONFLICT (id) DO UPDATE SET last_seen=now(),name=EXCLUDED.name,type=EXCLUDED.type, server=EXCLUDED.server,port=EXCLUDED.port,link=EXCLUDED.link,
			exit_country=CASE WHEN nodes.outbound=EXCLUDED.outbound THEN nodes.exit_country ELSE '' END,
			exit_checked=CASE WHEN nodes.outbound=EXCLUDED.outbound THEN nodes.exit_checked ELSE 'epoch' END,
			outbound=EXCLUDED.outbound`, n.ID, name, n.Type, n.Server, n.Port, n.Outbound, link)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if batch.Len() > 0 {
		results := s.pool.SendBatch(ctx, batch)
		if err := results.Close(); err != nil {
			return nil, err
		}
	}
	nodes, err := s.activeNodes(ctx, cfg.NodeGrace, true)
	if err != nil {
		return nil, err
	}
	active := nodes[:0]
	for _, n := range nodes {
		if n.CatalogOnly {
			source, ok := sources[n.ID]
			if !ok {
				continue
			}
			n.Sources = []string{source}
		}
		active = append(active, n)
	}
	return active, nil
}

func (s *Store) catalogCategories(ctx context.Context) ([]PoolCategory, error) {
	sources, err := s.ListExtSources(ctx)
	if err != nil {
		return nil, err
	}
	var groups []PoolCategory
	for _, source := range sources {
		if source.Enabled {
			groups = append(groups, PoolCategory{ID: catalogSourcePrefix + strconv.FormatInt(source.ID, 10), Name: source.Name})
		}
	}
	servers, err := s.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	for _, server := range servers {
		if serverUsable(server) && server.Route == routeBalancer {
			groups = append(groups, PoolCategory{ID: catalogServerPrefix + strconv.FormatInt(server.ID, 10), Name: server.Name})
		}
	}
	return groups, nil
}

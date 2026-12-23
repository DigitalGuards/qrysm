package validator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/pkg/errors"
	"github.com/theQRL/qrysm/api"
	"github.com/theQRL/qrysm/beacon-chain/rpc/qrl/shared"
	field_params "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	http2 "github.com/theQRL/qrysm/network/http"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/runtime/version"
	"go.opencensus.io/trace"
)

// skipRandaoVerification reports whether the request carries the skip_randao_verification
// flag. The beacon API defines it as a flag without a value, so its presence alone sets it;
// an explicit "true" is accepted as well.
func skipRandaoVerification(r *http.Request) bool {
	v, ok := r.URL.Query()["skip_randao_verification"]
	return ok && len(v) > 0 && (v[0] == "" || v[0] == "true")
}

// ProduceBlockV3 Requests a beacon node to produce a valid block, which can then be signed by a validator. The
// returned block may be blinded or unblinded, depending on the current state of the network as
// decided by the execution and beacon nodes.
// The beacon node must return an unblinded block if it obtains the execution payload from its
// paired execution node. It must only return a blinded block if it obtains the execution payload
// header from an MEV relay.
// Metadata in the response indicates the type of block produced, and the supported types of block
// will be added to as forks progress.
func (s *Server) ProduceBlockV3(w http.ResponseWriter, r *http.Request) {
	ctx, span := trace.StartSpan(r.Context(), "validator.ProduceBlockV3")
	defer span.End()

	if shared.IsSyncing(r.Context(), w, s.SyncChecker, s.HeadFetcher, s.TimeFetcher, s.OptimisticModeFetcher) {
		return
	}
	segments := strings.Split(r.URL.Path, "/")
	rawSlot := segments[len(segments)-1]
	rawRandaoReveal := r.URL.Query().Get("randao_reveal")
	rawGraffiti := r.URL.Query().Get("graffiti")

	slot, valid := shared.ValidateUint(w, "slot", rawSlot)
	if !valid {
		return
	}

	var randaoReveal []byte
	if skipRandaoVerification(r) {
		// The returned block is not proposable: a zero reveal is never the
		// pre-image of a commitment. The state root is still computed.
		randaoReveal = make([]byte, field_params.RandaoRevealLength)
	} else {
		rr, err := shared.DecodeHexWithLength(rawRandaoReveal, field_params.RandaoRevealLength)
		if err != nil {
			http2.HandleError(w, errors.Wrap(err, "unable to decode randao reveal").Error(), http.StatusBadRequest)
			return
		}
		randaoReveal = rr
	}
	var graffiti []byte
	if rawGraffiti != "" {
		g, err := shared.DecodeHexWithLength(rawGraffiti, 32)
		if err != nil {
			http2.HandleError(w, errors.Wrap(err, "unable to decode graffiti").Error(), http.StatusBadRequest)
			return
		}
		graffiti = g
	}

	s.produceBlockV3(ctx, w, r, &qrysmpb.BlockRequest{
		Slot:         primitives.Slot(slot),
		RandaoReveal: randaoReveal,
		Graffiti:     graffiti,
		SkipMevBoost: false,
	})
}

func (s *Server) produceBlockV3(ctx context.Context, w http.ResponseWriter, r *http.Request, v1alpha1req *qrysmpb.BlockRequest) {
	isSSZ := http2.RespondWithSsz(r)
	v1alpha1resp, err := s.V1Alpha1Server.GetBeaconBlock(ctx, v1alpha1req)
	if err != nil {
		http2.HandleError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set(api.ExecutionPayloadBlindedHeader, fmt.Sprintf("%v", v1alpha1resp.IsBlinded))
	w.Header().Set(api.ExecutionPayloadValueHeader, fmt.Sprintf("%d", v1alpha1resp.PayloadValue))
	optimistic, err := s.OptimisticModeFetcher.IsOptimistic(ctx)
	if err != nil {
		http2.HandleError(w, errors.Wrap(err, "Could not determine if the node is a optimistic node").Error(), http.StatusInternalServerError)
		return
	}
	if optimistic {
		http2.HandleError(w, "The node is currently optimistic and cannot serve validators", http.StatusServiceUnavailable)
		return
	}
	blindedZondBlock, ok := v1alpha1resp.Block.(*qrysmpb.GenericBeaconBlock_BlindedZond)
	if ok {
		w.Header().Set(api.VersionHeader, version.String(version.Zond))
		handleProduceBlindedZondV3(ctx, w, isSSZ, blindedZondBlock, v1alpha1resp.PayloadValue)
		return
	}
	zondBlock, ok := v1alpha1resp.Block.(*qrysmpb.GenericBeaconBlock_Zond)
	if ok {
		w.Header().Set(api.VersionHeader, version.String(version.Zond))
		handleProduceZondV3(ctx, w, isSSZ, zondBlock, v1alpha1resp.PayloadValue)
		return
	}
}

func handleProduceBlindedZondV3(
	ctx context.Context,
	w http.ResponseWriter,
	isSSZ bool,
	blk *qrysmpb.GenericBeaconBlock_BlindedZond,
	payloadValue uint64,
) {
	_, span := trace.StartSpan(ctx, "validator.ProduceBlockV3.internal.handleProduceBlindedZondV3")
	defer span.End()
	if isSSZ {
		sszResp, err := blk.BlindedZond.MarshalSSZ()
		if err != nil {
			http2.HandleError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http2.WriteSsz(w, sszResp, "blindedZondBlock.ssz")
		return
	}
	block, err := shared.BlindedBeaconBlockZondFromConsensus(blk.BlindedZond)
	if err != nil {
		http2.HandleError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonBytes, err := json.Marshal(block)
	if err != nil {
		http2.HandleError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http2.WriteJson(w, &ProduceBlockV3Response{
		Version:                 version.String(version.Zond),
		ExecutionPayloadBlinded: true,
		ExecutionPayloadValue:   fmt.Sprintf("%d", payloadValue),
		Data:                    jsonBytes,
	})
}

func handleProduceZondV3(
	ctx context.Context,
	w http.ResponseWriter,
	isSSZ bool,
	blk *qrysmpb.GenericBeaconBlock_Zond,
	payloadValue uint64,
) {
	_, span := trace.StartSpan(ctx, "validator.ProduceBlockV3.internal.handleProduceZondV3")
	defer span.End()
	if isSSZ {
		sszResp, err := blk.Zond.MarshalSSZ()
		if err != nil {
			http2.HandleError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http2.WriteSsz(w, sszResp, "zondBlock.ssz")
		return
	}
	block, err := shared.BeaconBlockZondFromConsensus(blk.Zond)
	if err != nil {
		http2.HandleError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonBytes, err := json.Marshal(block)
	if err != nil {
		http2.HandleError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http2.WriteJson(w, &ProduceBlockV3Response{
		Version:                 version.String(version.Zond),
		ExecutionPayloadBlinded: false,
		ExecutionPayloadValue:   fmt.Sprintf("%d", payloadValue), // mev not available at this point
		Data:                    jsonBytes,
	})
}

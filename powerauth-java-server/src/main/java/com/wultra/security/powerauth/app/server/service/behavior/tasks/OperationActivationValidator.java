/*
 * PowerAuth Server and related software components
 * Copyright (C) 2026 Wultra s.r.o.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package com.wultra.security.powerauth.app.server.service.behavior.tasks;

import com.wultra.security.powerauth.app.server.database.model.entity.ActivationRecordEntity;
import com.wultra.security.powerauth.app.server.database.model.entity.ApplicationEntity;
import com.wultra.security.powerauth.app.server.database.model.entity.OperationEntity;
import com.wultra.security.powerauth.app.server.database.model.enumeration.ActivationStatus;
import com.wultra.security.powerauth.app.server.database.repository.ActivationRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Validates that a user may claim, and an activation may approve, operations restricted by an activation ID or an activation flag.
 *
 * @author Lubos Racansky, lubos.racansky@wultra.com
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class OperationActivationValidator {

    private static final String ATTR_ACTIVATION_ID = "activationId";

    private final ActivationRepository activationRepository;

    /**
     * Check whether the user is not eligible to claim the operation, because the user has no active activation
     * that is able to approve it.
     * Such an activation must belong to one of the operation applications, match the operation activation ID
     * (if the operation has one) and have the operation activation flag (if the operation has one).
     * An operation without an activation ID and without an activation flag does not restrict the user.
     * <p>
     * When the claiming activation ID is given, only that activation is considered, even for an unrestricted operation.
     *
     * @param operation Operation to be claimed, must not be {@code null}.
     * @param userId User claiming the operation, must not be {@code null}.
     * @param claimingActivationId ID of the activation initiating the claim, may be {@code null} (any activation of the user is considered).
     * @return {@code true} if the claim is restricted and the user has no such activation, {@code false} otherwise.
     */
    public boolean noActivationAbleToApprove(final OperationEntity operation, final String userId, final String claimingActivationId) {
        final String requiredFlag = operation.getActivationFlag();
        final String requiredActivationId = operation.getActivationId();
        if (requiredFlag == null && requiredActivationId == null && claimingActivationId == null) {
            return false;
        }
        final Set<String> applicationIds = operation.getApplications().stream()
                .map(ApplicationEntity::getId)
                .collect(Collectors.toSet());
        return findCandidateActivations(userId, requiredActivationId, claimingActivationId)
                .noneMatch(activation -> isAbleToApprove(activation, userId, applicationIds, requiredFlag));
    }

    /**
     * Find activations that may be considered for the claim.
     * A direct lookup by ID is used when an activation ID is specified, the list query is used only otherwise.
     */
    private Stream<ActivationRecordEntity> findCandidateActivations(final String userId, final String requiredActivationId, final String claimingActivationId) {
        if (requiredActivationId != null && claimingActivationId != null && !requiredActivationId.equals(claimingActivationId)) {
            return Stream.empty();
        }
        final String activationId = claimingActivationId != null ? claimingActivationId : requiredActivationId;
        if (activationId == null) {
            return activationRepository.findByUserIdAndActivationStatusIn(userId, Set.of(ActivationStatus.ACTIVE), Pageable.unpaged()).stream();
        }
        return activationRepository.findById(activationId).stream();
    }

    /**
     * Single eligibility rule shared by the claim and the approval: the activation is ACTIVE, belongs to the user
     * and to one of the applications, and has the required flag (if any).
     */
    private static boolean isAbleToApprove(final ActivationRecordEntity activation, final String userId, final Set<String> applicationIds, final String requiredFlag) {
        return ActivationStatus.ACTIVE == activation.getActivationStatus()
                && userId.equals(activation.getUserId())
                && applicationIds.contains(activation.getApplication().getId())
                && (requiredFlag == null || activation.getFlags().contains(requiredFlag));
    }

    /**
     * Check whether the activation approving the operation has the activation flag required by the operation.
     * The approving activation is identified by the {@code activationId} entry of the additional data.
     * An operation without a required activation flag is always accepted.
     *
     * The activation must also be ACTIVE and belong to the operation user and to the application of the approval request,
     * the same rule as for the claim.
     * When a flag is required, the {@code activationId} entry must be present and be a {@link String},
     * otherwise the check fails.
     *
     * @param operation Operation to be approved, must not be {@code null}; its user must already be verified against the approval request.
     * @param applicationId Application ID of the approval request, may be {@code null} (the check then fails if a flag is required).
     * @param additionalData Additional data of the approval request, must not be {@code null}.
     * @return {@code true} if no flag is required, or the approving activation is ACTIVE, has the flag, belongs to the operation user
     * and belongs to the application of the approval request; {@code false} otherwise.
     */
    public boolean approvingActivationHasFlag(
            final OperationEntity operation,
            final String applicationId,
            final Map<String, Object> additionalData) {

        final String requiredFlag = operation.getActivationFlag();
        if (requiredFlag == null) {
            return true;
        }
        final Object activationId = additionalData.get(ATTR_ACTIVATION_ID);
        final boolean matches = activationId instanceof String id
                && operation.getUserId() != null
                && applicationId != null
                && activationRepository.findById(id)
                .filter(activation -> isAbleToApprove(activation, operation.getUserId(), Set.of(applicationId), requiredFlag))
                .isPresent();
        if (!matches) {
            logger.warn("action: activationFlagMatch, state: failed, operationId: {}, requiredFlag: {}, activationId: {}", operation.getId(), requiredFlag, activationId);
        }
        return matches;
    }
}

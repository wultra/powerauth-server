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


import com.wultra.security.powerauth.app.server.database.model.entity.OperationEntity;
import com.wultra.security.powerauth.app.server.database.model.enumeration.OperationStatusDo;
import com.wultra.security.powerauth.app.server.database.repository.OperationRepository;
import com.wultra.security.powerauth.app.server.service.exceptions.GenericServiceException;
import com.wultra.security.powerauth.app.server.service.i18n.LocalizationProvider;
import com.wultra.security.powerauth.app.server.service.model.ServiceError;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Date;

/**
 * Claims operations for users, shared by the v3 and v4 operation behaviors.
 *
 * @author Lubos Racansky, lubos.racansky@wultra.com
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class OperationClaimHandler {

    private final OperationRepository operationRepository;
    private final OperationActivationValidator operationActivationValidator;
    private final LocalizationProvider localizationProvider;

    /**
     * Claim the operation for the user, or check that the user is already granted to access the operation.
     * Only a pending and not expired operation is processed, any other operation is returned unchanged.
     *
     * Without the activation ID, the user eligibility is checked only on the first claim (when the operation has no user yet);
     * a given activation ID is always checked.
     *
     * @param source Operation to be claimed.
     * @param userId User claiming the operation, the operation is returned unchanged when {@code null}.
     * @param activationId ID of the activation initiating the claim, may be {@code null}.
     * @param currentTimestamp Current timestamp used to detect an expired operation.
     * @return Operation with the user assigned.
     * @throws GenericServiceException With {@link ServiceError#OPERATION_NOT_FOUND} when the operation belongs to another user
     * or the user (the activation) is not able to approve the operation.
     */
    public OperationEntity claimOperation(final OperationEntity source, final String userId, final String activationId, final Date currentTimestamp) throws GenericServiceException {
        if (userId == null) {
            return source;
        }

        if (source.getStatus() != OperationStatusDo.PENDING || source.getTimestampExpires().before(currentTimestamp)) {
            return source;
        }

        final String operationId = source.getId();
        final String expectedUserId = source.getUserId();
        final boolean claimedByAnotherUser = expectedUserId != null && !expectedUserId.equals(userId);
        if (claimedByAnotherUser) {
            logger.warn("Operation ID: {}, was accessed by user: {}, while previously assigned to user: {}.", operationId, userId, expectedUserId);
            throw localizationProvider.buildExceptionForCode(ServiceError.OPERATION_NOT_FOUND);
        }
        if ((expectedUserId == null || activationId != null)
                && operationActivationValidator.noActivationAbleToApprove(source, userId, activationId)) {
            logger.warn("Operation ID: {} cannot be claimed by user: {} with activation: {}, no active activation matches the operation activation ID or flag.", operationId, userId, activationId);
            throw localizationProvider.buildExceptionForCode(ServiceError.OPERATION_NOT_FOUND);
        }
        if (expectedUserId == null) {
            source.setUserId(userId);
            logger.info("Operation ID: {} will be assigned to the user {}.", operationId, userId);
            return operationRepository.save(source);
        }

        return source;
    }
}

const Joi = require("joi");

/**
 * Validation schemas per event type.
 * Note: file action can now be combined values like "read+write" or "delete"
 * because Windows access masks often combine multiple permission bits.
 */

const baseFields = {
  userId:          Joi.string().min(1).max(100).required(),
  sourceHost:      Joi.string().min(1).max(100).required(),
  sourceCollector: Joi.string().min(1).max(100).optional(),
  eventTimestamp:  Joi.date().iso().required(),
  rawEventId:      Joi.string().optional(),
};

const loginDetailsSchema = Joi.object({
  logonType: Joi.string().required(),
  success:   Joi.boolean().required(),
  ipAddress: Joi.string().allow("", null).optional(),
  action:    Joi.string().allow("", null).optional(),
});

const fileAccessDetailsSchema = Joi.object({
  filePath: Joi.string().required(),
  // Accept any action string — combined values like "read+write",
  // "access+read", "delete" are all valid from Windows bitwise decoding
  action: Joi.string().required(),
});

const usbDetailsSchema = Joi.object({
  deviceId:   Joi.string().required(),
  deviceName: Joi.string().allow("", null).optional(),
  action:     Joi.string().valid("connected", "disconnected").required(),
  vendorId:   Joi.string().allow("", null).optional(),
});

const networkDetailsSchema = Joi.object({
  destination:      Joi.string().required(),
  protocol:         Joi.string().required(),
  bytesTransferred: Joi.number().min(0).optional(),
  processName:      Joi.string().allow("", null).optional(),
  remotePort:       Joi.number().optional(),
  isUnusualPort:    Joi.boolean().optional(),
});

const detailsSchemaByType = {
  login:       loginDetailsSchema,
  file_access: fileAccessDetailsSchema,
  usb:         usbDetailsSchema,
  network:     networkDetailsSchema,
};

function validateLogEvent(payload) {
  const envelopeSchema = Joi.object({
    eventType:      Joi.string().valid("login", "file_access", "usb", "network").required(),
    ...baseFields,
    details:        Joi.object().required(),
  });

  const { error: envelopeError, value: envelopeValue } = envelopeSchema.validate(payload, {
    abortEarly:    false,
    stripUnknown: true,
  });

  if (envelopeError) return { error: envelopeError };

  const detailsSchema = detailsSchemaByType[envelopeValue.eventType];
  const { error: detailsError, value: detailsValue } = detailsSchema.validate(
    envelopeValue.details,
    { abortEarly: false, stripUnknown: true }
  );

  if (detailsError) return { error: detailsError };

  return {
    error: null,
    value: { ...envelopeValue, details: detailsValue },
  };
}

module.exports = { validateLogEvent };
